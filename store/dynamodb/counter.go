package dynamodb

import (
	"context"
	"errors"
	"strconv"
	"strings"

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
//
// An add with an idempotency key (record 0044) is the same one UpdateItem, which also records its key in the item. The item keeps its keys
// in two generations of at most N each: the add appends its key to the newer while that holds fewer than N, and the add that finds it
// full makes it the older generation, drops the older one with the attributes of its keys, and starts a new one with its own key, in one
// conditional UpdateItem built from the item the failed update returned (addRoll). So the item keeps at least the last N keys and at most
// 2N, no add is ever refused for holding many, and the add that rolls is one write more than the others only when the first attempt, which
// does not know the item, failed on the full generation: once for every N new keys.
//
// Every write of an add is sent again by the SDK only after an answer that says it was not applied (retry.go), so a failed condition is
// the answer to the one write that was sent: a ceiling refusal is never the driver's own add counted against itself, and an add is never
// counted twice. An add whose answer is lost (a 5xx, a timeout, a dropped connection) may have been applied: it is unavailable, and a
// caller that sends it again without an idempotency key may count it twice; one with a key is answered the first answer.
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
		counter, version, old, err := s.addLive(ctx, key, m.GetDelta(), most, now, m.GetIdempotencyKey())
		switch {
		case err != nil:
			return nil, s.failed(ctx, "Add", err)
		case old == nil:
			return connect.NewResponse(&storev1alpha1.AddResponse{Counter: counter, Version: version}), nil
		case old.found && old.item.live(now):
			if a, ok := old.item.keys[m.GetIdempotencyKey()]; ok && m.GetIdempotencyKey() != "" {
				return connect.NewResponse(&storev1alpha1.AddResponse{Counter: a.counter, Version: uint64(a.version), Replayed: true}), nil //nolint:gosec // a version is never negative
			}
			if old.item.counter > most {
				return nil, s.refused(ctx, "Add", ceilingRefused())
			}
			if m.GetIdempotencyKey() != "" && len(old.item.keysNew) >= s.idemKeys {
				lost, err := s.addRoll(ctx, key, old.item, m, now)
				if err != nil {
					return nil, s.failed(ctx, "Add", err)
				}
				if !lost {
					return connect.NewResponse(&storev1alpha1.AddResponse{Counter: old.item.counter + m.GetDelta(), Version: old.item.version + 1}), nil
				}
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
func (s *Service) addLive(ctx context.Context, key []byte, delta, most, now int64, idem string) (int64, uint64, *seen, error) {
	update := "SET #c = if_not_exists(#c, :zero) + :d, #v = #v + :one"
	cond := "attribute_exists(#pk) AND (attribute_not_exists(#exp) OR #exp > :now) AND (attribute_not_exists(#c) OR #c <= :most)"
	names := map[string]string{"#c": attrCounter, "#v": attrVersion, "#pk": attrPK, "#exp": attrExpires}
	values := map[string]types.AttributeValue{
		":zero": num(0), ":d": num(delta), ":one": num(1), ":now": num(now), ":most": num(most),
	}
	if idem != "" {
		// The key is recorded by the same write that adds, from the values the write makes: a SET reads the item as it was, so the
		// counter and the version it records are the old ones plus the same terms the sets above use.
		update += ", #ic = if_not_exists(#c, :zero) + :d, #iv = #v + :one, #ka = list_append(if_not_exists(#ka, :none), :k)"
		cond += " AND attribute_not_exists(#ic) AND (attribute_not_exists(#ka) OR size(#ka) < :n)"
		names["#ic"], names["#iv"], names["#ka"] = prefixKeyCounter+idem, prefixKeyVersion+idem, attrKeysNew
		values[":none"] = &types.AttributeValueMemberL{Value: []types.AttributeValue{}}
		values[":k"] = nameList([]string{idem})
		values[":n"] = num(int64(s.idemKeys))
	}
	out, err := s.api.UpdateItem(ctx, &awsdynamodb.UpdateItemInput{
		TableName:                           aws.String(s.table),
		Key:                                 itemKey(key),
		UpdateExpression:                    aws.String(update),
		ConditionExpression:                 aws.String(cond),
		ExpressionAttributeNames:            names,
		ExpressionAttributeValues:           values,
		ReturnValues:                        types.ReturnValueUpdatedNew,
		ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
	}, retryUnappliedOnly)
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
	if idem := m.GetIdempotencyKey(); idem != "" {
		next.keys = map[string]keyed{idem: {counter: next.counter, version: int64(next.version)}} //nolint:gosec // a version is never negative
		next.keysNew = []string{idem}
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

// addRoll is the add of a key to an item whose newer generation of keys is full: one conditional UpdateItem, guarded on the version that was
// read (so the counter, the generations and their names are as they were read, and the answer is known here), that adds, records the key
// as the first of a new newer generation, makes the full one the older generation, and removes the attributes of the keys of the older
// generation it replaces, two for each. It needs at most 2N+8 operands, which is why N is at most MaxIdempotencyKeys. lost reports a
// guard that failed: another writer changed the item since the read.
func (s *Service) addRoll(ctx context.Context, key []byte, old *stored, m *storev1alpha1.AddRequest, now int64) (bool, error) {
	idem := m.GetIdempotencyKey()
	counter, version := old.counter+m.GetDelta(), old.version+1
	update := "SET #c = :c, #v = :nv, #ic = :c, #iv = :nv, #ka = :k, #kp = :p"
	names := map[string]string{
		"#c": attrCounter, "#v": attrVersion, "#pk": attrPK, "#exp": attrExpires,
		"#ic": prefixKeyCounter + idem, "#iv": prefixKeyVersion + idem, "#ka": attrKeysNew, "#kp": attrKeysOld,
	}
	values := map[string]types.AttributeValue{
		":c": num(counter), ":nv": unum(version), ":ver": unum(old.version), ":now": num(now),
		":k": nameList([]string{idem}), ":p": nameList(old.keysNew),
	}
	var drops []string
	for i, name := range old.keysOld {
		if name == idem {
			continue
		}
		a, b := "#r"+strconv.Itoa(i), "#s"+strconv.Itoa(i)
		names[a], names[b] = prefixKeyCounter+name, prefixKeyVersion+name
		drops = append(drops, a, b)
	}
	if len(drops) > 0 {
		update += " REMOVE " + strings.Join(drops, ", ")
	}
	_, err := s.api.UpdateItem(ctx, &awsdynamodb.UpdateItemInput{
		TableName:                 aws.String(s.table),
		Key:                       itemKey(key),
		UpdateExpression:          aws.String(update),
		ConditionExpression:       aws.String("attribute_exists(#pk) AND #v = :ver AND (attribute_not_exists(#exp) OR #exp > :now) AND attribute_not_exists(#ic)"),
		ExpressionAttributeNames:  names,
		ExpressionAttributeValues: values,
	}, retryUnappliedOnly)
	if err != nil {
		var failed *types.ConditionalCheckFailedException
		if errors.As(err, &failed) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}
