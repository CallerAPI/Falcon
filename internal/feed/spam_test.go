package feed

import "testing"

// Mexico dropped the 1 after 52 in 2019. Calls still carry it, the list does not.
func TestContainsReadsAnOldMexicanMobile(t *testing.T) {
	const mx = "+52" + "5512345678"
	for _, tc := range []struct {
		row, caller string
		want        bool
	}{
		{mx, mx, true},
		{mx, "+521" + "5512345678", true},
		{mx, "521" + "5512345678", true},
		{mx, "+521" + "5512345679", false},
		{"+52" + "551234567", "+521" + "551234567", false},
		{"+52" + "55123456789", "+521" + "55123456789", false},
		{"+521" + "5512345678", "+521" + "5512345678", true},
		// No Mexican number starts with 0 or 1.
		{"+52" + "0000000000", "+521" + "0000000000", false},
		{"+52" + "1512345678", "+521" + "1512345678", false},
		// 13 digits of Brazil and Germany, with a 1 at the same place.
		{"+55" + "1987654321", "+551" + "1987654321", false},
		{"+49" + "5112345678", "+491" + "5112345678", false},
	} {
		var s Spam
		s.LoadNumbers([]string{tc.row})
		if got := s.Contains(tc.caller); got != tc.want {
			t.Errorf("list %s, caller %s: %t, want %t", tc.row, tc.caller, got, tc.want)
		}
	}
}
