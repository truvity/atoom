package dynamodb_test

// The scoped handler of the item port (record 0043) over this driver, against DynamoDB Local: that two scopes of one table never see each
// other, through every call. The driver keeps no change log, so the cases that need it are skipped by the kit, which reads Capabilities.

import (
	"testing"

	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"github.com/truvity/atoom/store/scoped/scopedtest"
)

func TestScopedKit(t *testing.T) {
	scopedtest.Run(t, func(t *testing.T) storev1alpha1connect.ItemServiceClient { return start(t).client })
}
