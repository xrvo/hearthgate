package project

// recordProgress returns a Progress that keeps every event, and the events so far.
func recordProgress() (Progress, *[]Event) {
	var events []Event
	return func(e Event) { events = append(events, e) }, &events
}

// stepsOf returns the Step of each EventStep, in order.
func stepsOf(events []Event) []string {
	var out []string
	for _, e := range events {
		if e.Kind == EventStep {
			out = append(out, e.Step)
		}
	}
	return out
}
