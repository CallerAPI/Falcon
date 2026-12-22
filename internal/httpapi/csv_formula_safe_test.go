package httpapi

import (
	"testing"
)

func TestCSVFormulaSafeSemantics(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"=HYPERLINK(1)", "'=HYPERLINK(1)"},
		{"=2+3", "'=2+3"},
		{"+cmd|evil", "'+cmd|evil"},
		{"-2+cmd", "'-2+cmd"},
		{"@SUM(1)", "'@SUM(1)"},
		{"	2+3", "'	2+3"},
		{"\r2+3", "'\r2+3"},
		{"Acme-SBC/1.0", "Acme-SBC/1.0"},
		{"192.0.2.98", "192.0.2.98"},
		// The engine stores From/To as digits-only E.164 (NormalizeE164
		// keeps a leading plus and digits only), so a stored phone value is
		// exactly "+" followed by digits. Anything else that could start a
		// spreadsheet formula gets the apostrophe prefix.
		{"+15512124567", "+15512124567"},
		{"+177", "+177"},
		{"+1 555 " + "123 4567", "'+1 555 " + "123 4567"},
		{"+1-555-" + "123-4567", "'+1-555-" + "123-4567"},
		{"\x0a=2+3", "'\x0a=2+3"},
		// A folded header can put spaces before the first character.
		{" =2+3", "' =2+3"},
		{"  +cmd|evil", "'  +cmd|evil"},
		{" -2+cmd", "' -2+cmd"},
		{" @SUM(1)", "' @SUM(1)"},
		{" +1555" + "1234567", "' +1555" + "1234567"},
		{" Acme-SBC/1.0", " Acme-SBC/1.0"},
		{"  ", "  "},
	}
	for _, c := range cases {
		if got := csvFormulaSafe(c.in); got != c.want {
			t.Errorf("csvFormulaSafe(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
