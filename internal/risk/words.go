package risk

import "fmt"

// Lead is the sentence before the reasons when they are about a part of the
// calls. It is empty when they are about all of them.
func (s Score) Lead(calls int64) string {
	what := map[string]string{
		partNames[partNeighbor]:   "that show a caller ID next to the called number",
		partNames[partSequential]: "that go to a number next to one just called",
		partNames[partListed]:     "from caller IDs on the spam list",
	}[s.Part]
	if what == "" {
		return ""
	}
	if s.few {
		what += ", without the fifth and later calls to one number"
	}
	return fmt.Sprintf("Judged on the %d of %d calls %s", s.PartCalls, calls, what)
}
