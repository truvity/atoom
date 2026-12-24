package directory

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	v1 "atoom.id/directory/gen/atoom/directory/v1alpha1"
	"atoom.id/directory/gen/atoom/directory/v1alpha1/directoryv1alpha1connect"
)

// ReadAccounts reads ListAccounts to its clean end. A stream that does not end cleanly is an error and no account.
func ReadAccounts(ctx context.Context, c directoryv1alpha1connect.DirectoryServiceClient) ([]*v1.Account, error) {
	stream, err := c.ListAccounts(ctx, connect.NewRequest(&v1.ListAccountsRequest{}))
	if err != nil {
		return nil, err
	}
	var out []*v1.Account
	for stream.Receive() {
		out = append(out, stream.Msg().GetAccounts()...)
	}
	if err := errors.Join(stream.Err(), stream.Close()); err != nil {
		return nil, err
	}
	return out, nil
}

// ReadGroups reads ListGroups to its clean end and joins the messages of one group. A stream that does not end cleanly is an error
// and no group.
func ReadGroups(ctx context.Context, c directoryv1alpha1connect.DirectoryServiceClient) ([]*v1.Group, error) {
	stream, err := c.ListGroups(ctx, connect.NewRequest(&v1.ListGroupsRequest{}))
	if err != nil {
		return nil, err
	}
	var out []*v1.Group
	for stream.Receive() {
		g := stream.Msg().GetGroup()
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
