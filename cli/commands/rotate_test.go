package commands

import (
	"testing"

	"github.com/stretchr/testify/require"
	"opensesam.org/sesam/core"
)

func TestReasonRefs(t *testing.T) {
	cut := func(seqID uint64, user string) core.RotationReason {
		return core.RotationReason{SeqID: seqID, Kind: core.RotationAccessCut, User: user}
	}

	tests := []struct {
		name    string
		reasons []core.RotationReason
		skip    []uint64
		want    string
	}{
		{name: "none", want: ""},
		{
			name:    "one entry cutting several users shows once",
			reasons: []core.RotationReason{cut(79, "bob"), cut(79, "carol"), cut(79, "dave")},
			want:    "#79",
		},
		{
			name:    "distinct entries in seq order",
			reasons: []core.RotationReason{cut(12, "bob"), cut(14, "carol"), cut(12, "dave")},
			want:    "#12,#14",
		},
		{
			name:    "skipped entries are left out",
			reasons: []core.RotationReason{cut(12, "bob"), cut(14, "carol"), cut(14, "dave")},
			skip:    []uint64{12},
			want:    "#14",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, reasonRefs(tc.reasons, tc.skip))
		})
	}
}
