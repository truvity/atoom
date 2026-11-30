package dynamodb

import (
	"context"
	"errors"
	"strconv"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
)

// Add adds to the counter of a key (store/docs/store-port.md "Counters"; docs/layout.md "Counters").
//
// The add to a live item is one UpdateItem: SET c = if_not_exists(c, 0) + delta and v = v + 1, on the condition that the item is there, not
// past its expiry and at most ceiling - delta. DynamoDB applies the condition and the sum in one write, so concurrent adds never pass the
// ceiling and never lose a unit; it is never a read and then a compare-and-set. When the condition fails the driver looks at the item the
// failure names (or reads it): a live item above the bound is the refusal ceiling; an absent or expired one is made, with the counter delta,
// by one put guarded on the version that was read, as a Transact put is (the index entries of an expired item are removed with it). A write
// that lost a race reads and decides again, up to eight times.
func (s *Service) Add(ctx context.Context, req *connect.Request[storev1alpha1.AddRequest]) (*connect.Response[storev1alpha1.AddResponse], error) {
	m := req.Msg
	most, err := checkAdd(m)
	if err != nil {
		return nil, s.refused(ctx, "Add", err)
	}
	if most < 0 {
		// Even an absent item starts from 0: no add fits under a bound below 0.
		return nil, s.refused(ctx, "Add", ceilingRefused())
	}
	key := m.GetKey()
	for attempt := range maxAttempts {
		if attempt > 0 {
			if err := sleep(ctx, backoff(attempt)); err != nil {
				return nil, s.failed(ctx, "Add", err)
			}
		}
		now := s.nowMs()
		counter, version, old, err := s.addLive(ctx, key, m.GetDelta(), most, now)
		switch {
		case err != nil:
			return nil, s.failed(ctx, "Add", err)
		case old == nil:
			return connect.NewResponse(&storev1alpha1.AddResponse{Counter: counter, Version: version}), nil
		case old.found && old.item.live(now):
			if old.item.counter > most {
				return nil, s.refused(ctx, "Add", ceilingRefused())
			}
			continue // the item changed between the update and the read
		}
		var prev *stored
		if old.found {
			prev = old.item
		}
		version, lost, err := s.addCreate(ctx, key, prev, m)
		if err != nil {
			return nil, s.failed(ctx, "Add", err)
		}
		if !lost {
			return connect.NewResponse(&storev1alpha1.AddResponse{Counter: m.GetDelta(), Version: version}), nil
		}
	}
	return nil, s.failed(ctx, "Add", errors.New("dynamodb: the add lost its race eight times"))
}

// seen is the item an add found when its update did not apply: found is false when there is none.
type seen struct {
	found bool
	item  *stored
}

// addLive is the one conditional UpdateItem of an add to a live item. It returns the counter and the version after the add, or, when the
// condition failed, what is there now (from the failure, or a strongly consistent read when DynamoDB did not return it).
func (s *Service) addLive(ctx context.Context, key []byte, delta, most, now int64) (int64, uint64, *seen, error) {
	out, err := s.api.UpdateItem(ctx, &awsdynamodb.UpdateItemInput{
		TableName:        aws.String(s.table),
		Key:              itemKey(key),
		UpdateExpression: aws.String("SET #c = if_not_exists(#c, :zero) + :d, #v = #v + :one"),
		ConditionExpression: aws.String("attribute_exists(#pk) AND (attribute_not_exists(#exp) OR #exp > :now) " +
			"AND (attribute_not_exists(#c) OR #c <= :most)"),
		ExpressionAttributeNames: map[string]string{"#c": attrCounter, "#v": attrVersion, "#pk": attrPK, "#exp": attrExpires},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":zero": num(0), ":d": num(delta), ":one": num(1), ":now": num(now), ":most": num(most),
		},
		ReturnValues:                        types.ReturnValueUpdatedNew,
		ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
	})
	if err == nil {
		c, okc := out.Attributes[attrCounter].(*types.AttributeValueMemberN)
		v, okv := out.Attributes[attrVersion].(*types.AttributeValueMemberN)
		if !okc || !okv {
			return 0, 0, nil, errBadItem
		}
		counter, errc := strconv.ParseInt(c.Value, 10, 64)
		version, errv := strconv.ParseUint(v.Value, 10, 64)
		if errc != nil || errv != nil {
			return 0, 0, nil, errBadItem
		}
		return counter, version, nil, nil
	}
	var failed *types.ConditionalCheckFailedException
	if !errors.As(err, &failed) {
		return 0, 0, nil, err
	}
	if len(failed.Item) > 0 {
		it, err := decode(failed.Item)
		if err != nil {
			return 0, 0, nil, err
		}
		return 0, 0, &seen{found: true, item: it}, nil
	}
	// No item in the failure: none is there, or the engine did not return it (DynamoDB Local may not); a read tells.
	current, err := s.batchGet(ctx, [][]byte{key}, true)
	if err != nil {
		return 0, 0, nil, err
	}
	it, ok := current[string(key)]
	return 0, 0, &seen{found: ok, item: it}, nil
}

// addCreate makes the item of an add on a key that is absent or past its expiry: an empty value, the counter delta and the add's expiry, at
// version 1, or the version after the expired item's. The put is guarded on what was read, and the index entries of the expired item go with
// it, as in a Transact. lost reports a guard that failed: another writer changed the key since the read.
func (s *Service) addCreate(ctx context.Context, key []byte, old *stored, m *storev1alpha1.AddRequest) (uint64, bool, error) {
	next := &stored{key: key, version: 1, value: []byte{}, counter: m.GetDelta()}
	if old != nil {
		next.version = old.version + 1
	}
	if m.GetExpiresAt() != nil {
		next.expMs, next.hasExp = tsToMs(m.GetExpiresAt()), true
	}
	cond, names, values := guard(old)
	actions := []action{{kind: kindPut, item: types.TransactWriteItem{Put: &types.Put{
		TableName: aws.String(""), Item: next.attributes(), ConditionExpression: aws.String(cond),
		ExpressionAttributeNames: names, ExpressionAttributeValues: values,
	}}}}
	if old != nil {
		for _, e := range old.indexes {
			actions = append(actions, action{kind: kindDelete, item: types.TransactWriteItem{Delete: &types.Delete{
				TableName: aws.String(""), Key: entryKey(e, key),
			}}})
		}
	}
	lost, err := s.write(ctx, actions)
	return next.version, lost, err
}
