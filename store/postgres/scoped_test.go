package postgres_test

// The scoped handler of the item port (record 0043) over this driver, against PostgreSQL: that two scopes of one store never see each
// other, through every call, the change log included.

import (
	"testing"

	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"github.com/truvity/atoom/store/scoped/scopedtest"
)

func TestScopedKit(t *testing.T) {
	scopedtest.Run(t, func(t *testing.T) storev1alpha1connect.ItemServiceClient { return newStore(t).c })
}
