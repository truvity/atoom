package directory

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"

	v1 "atoom.id/directory/gen/atoom/directory/v1alpha1"
	"atoom.id/directory/gen/atoom/directory/v1alpha1/directoryv1alpha1connect"
)

// IsAbsent reports whether a refusal of the port says that there is no such account or group: the code not_found and the reason
// absent, both. A not_found from anything else on the way is not that.
func IsAbsent(err error) bool {
	reason, ok := refusal.Reason(err)
	return ok && reason == ReasonAbsent && connect.CodeOf(err) == connect.CodeNotFound
}

var errMessage = connect.NewError(connect.CodeInternal, errors.New("directory: a message of the stream is not one the port allows"))

// ReadAccounts reads ListAccounts to its clean end. A stream that does not end cleanly is an error and no account; so is an
// account with no id or no state.
func ReadAccounts(ctx context.Context, c directoryv1alpha1connect.DirectoryServiceClient) ([]*v1.Account, error) {
	stream, err := c.ListAccounts(ctx, connect.NewRequest(&v1.ListAccountsRequest{}))
	if err != nil {
		return nil, err
	}
	var out []*v1.Account
	for stream.Receive() {
		for _, a := range stream.Msg().GetAccounts() {
			// An unspecified state would read as neither active nor suspended.
			if a.GetId() == "" || a.GetState() == v1.AccountState_ACCOUNT_STATE_UNSPECIFIED {
				return nil, errors.Join(errMessage, stream.Close())
			}
			out = append(out, a)
		}
	}
	if err := errors.Join(stream.Err(), stream.Close()); err != nil {
		return nil, err
	}
	return out, nil
}

// ReadGroups reads ListGroups to its clean end and joins the messages of one group. A stream that does not end cleanly is an error
// and no group; so is a message with no group or a group with no id.
func ReadGroups(ctx context.Context, c directoryv1alpha1connect.DirectoryServiceClient) ([]*v1.Group, error) {
	stream, err := c.ListGroups(ctx, connect.NewRequest(&v1.ListGroupsRequest{}))
	if err != nil {
		return nil, err
	}
	var out []*v1.Group
	for stream.Receive() {
		g := stream.Msg().GetGroup()
		if g.GetId() == "" {
			return nil, errors.Join(errMessage, stream.Close())
		}
		if n := len(out); n > 0 && out[n-1].GetId() == g.GetId() {
			out[n-1].Members = append(out[n-1].Members, g.GetMembers()...)
			continue
		}
		out = append(out, g)
	}
	if err := errors.Join(stream.Err(), stream.Close()); err != nil {
		return nil, err
	}
	return out, nil
}
