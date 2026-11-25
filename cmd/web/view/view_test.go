package view

import (
	"context"
	"html/template"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/monitor"
)

type server struct{ greeting string }

func render(ctx context.Context, s *server, in Input) (template.HTML, error) {
	return template.HTML(template.HTMLEscapeString(s.greeting + " " + in.Params["host"])), nil
}

func dashboard() View[*server] {
	return View[*server]{
		Name:   "hostname",
		Params: []string{"host", "range"},
		Regions: []Region[*server]{
			{ID: "map", On: monitor.ChangeProbe | monitor.ChangeGateway, Render: render},
			{ID: "progress", On: TopicProgress, Render: render},
		},
	}
}

func TestRegistry(t *testing.T) {
	var views Registry[*server]
	views.Register(dashboard())
	views.Register(View[*server]{Name: "activity", Regions: []Region[*server]{{ID: "events", On: monitor.ChangeEvents, Render: render}}})
	if got := views.Names(); !reflect.DeepEqual(got, []string{"activity", "hostname"}) {
		t.Fatalf("Names = %v", got)
	}
	v, ok := views.Lookup("hostname")
	if !ok {
		t.Fatal("Lookup lost the view")
	}
	if _, ok := views.Lookup("../etc"); ok {
		t.Fatal("Lookup found an unregistered name")
	}
	reg, ok := v.Region("map")
	if !ok || !reg.On.Has(monitor.ChangeGateway) || reg.On.Has(TopicProgress) {
		t.Fatalf("Region(map) = %+v, %v", reg, ok)
	}

	// Only declared parameters get through, first value each.
	q, _ := url.ParseQuery("view=hostname&host=a.example.com&host=b.example.com&evil=1&range=7d")
	in := Input{Params: v.Pick(q)}
	if !reflect.DeepEqual(in.Params, map[string]string{"host": "a.example.com", "range": "7d"}) {
		t.Fatalf("Pick = %v", in.Params)
	}
	if got := v.Query(map[string]string{"range": "24h", "host": "a&b", "evil": "x"}); got != "host=a%26b&range=24h" {
		t.Fatalf("Query = %q", got)
	}
	html, err := reg.Render(context.Background(), &server{greeting: "<hi>"}, in)
	if err != nil || html != "&lt;hi&gt; a.example.com" {
		t.Fatalf("Render = %q, %v", html, err)
	}
}

func TestRegisterRejectsMistakes(t *testing.T) {
	good := Region[*server]{ID: "map", On: monitor.ChangeProbe, Render: render}
	for name, v := range map[string]View[*server]{
		"bad name":         {Name: "Dash", Regions: []Region[*server]{good}},
		"long name":        {Name: strings.Repeat("a", 33), Regions: []Region[*server]{good}},
		"no regions":       {Name: "dash"},
		"bad param":        {Name: "dash", Params: []string{"a b"}, Regions: []Region[*server]{good}},
		"param named view": {Name: "dash", Params: []string{"view"}, Regions: []Region[*server]{good}},
		"bad region id":    {Name: "dash", Regions: []Region[*server]{{ID: "x\"y", On: 1, Render: render}}},
		"repeated region":  {Name: "dash", Regions: []Region[*server]{good, good}},
		"no topic":         {Name: "dash", Regions: []Region[*server]{{ID: "map", Render: render}}},
		"no render":        {Name: "dash", Regions: []Region[*server]{{ID: "map", On: 1}}},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("Register accepted it")
				}
			}()
			var views Registry[*server]
			views.Register(v)
		})
	}
	t.Run("twice", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("Register accepted a name twice")
			}
		}()
		var views Registry[*server]
		views.Register(dashboard())
		views.Register(dashboard())
	})
}

func TestPageTopicsDontCollideWithTheStore(t *testing.T) {
	page := TopicProgress | TopicPending | TopicEdgeLog
	if page.Has(monitor.ChangeAll) {
		t.Fatal("page topics overlap the store's changes")
	}
	if TopicProgress == TopicPending || TopicPending == TopicEdgeLog {
		t.Fatal("page topics repeat a bit")
	}
}

func TestSessionEnds(t *testing.T) {
	var ends SessionEnds
	var got []string
	stop := ends.Listen(func(id SessionID, why EndReason) { got = append(got, "a:"+string(id)+":"+why.String()) })
	ends.Listen(func(id SessionID, why EndReason) { got = append(got, "b:"+string(id)) })
	ends.End("s1", EndLogout)
	stop()
	ends.End("s2", EndExpired)
	want := []string{"a:s1:logout", "b:s1", "b:s2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if EndPasswordChanged.String() != "password changed" {
		t.Fatal("EndReason has no name")
	}
}
