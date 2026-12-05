package core

import "happy.local/happy/internal/iconlibrary"

// Owned Happy navigation geometry from web/src/NavigationIcon.vue. No external pack.
func ownedIconBuiltins() ([]iconlibrary.Builtin, error) {
	shapes := []struct{ id, path string }{
		{"overview", "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z"},
		{"network", "M4 5h16v5H4z M12 10v5 M4 19v-4h16v4 M2 19h4 M10 19h4 M18 19h4"},
		{"web", "M3 4h18v16H3z M3 9h18 M7 6.5h.01 M10 6.5h.01"},
		{"files", "M3 6h7l2 3h9v11H3z M3 6V4h7l2 2"},
		{"devices", "M4 3h16v13H4z M8 21h8 M12 16v5 M7 7h10 M7 11h6"},
		{"automation", "M13 2 4 14h7l-1 8 10-12h-7z"},
		{"system", "M4 5h16 M4 12h16 M4 19h16 M8 3v4 M16 10v4 M9 17v4"},
		{"settings", "M4 5h16 M4 12h16 M4 19h16 M8 3v4 M16 10v4 M9 17v4"},
		{"certificate", "M12 2 4 5v6c0 5 8 11 8 11s8-6 8-11V5z M8 12l3 3 5-6"},
		{"database", "M4 6c0-5 16-5 16 0s-16 5-16 0v12c0 5 16 5 16 0V6 M4 12c0 5 16 5 16 0"},
		{"log", "M5 3h14v18H5z M8 8h8 M8 12h8 M8 16h5"},
		{"terminal", "M3 4h18v16H3z M7 9l3 3-3 3 M13 15h4"},
		{"clock", "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18 M12 7v5l3 2"},
		{"key", "M9 15a6 6 0 1 1 5-5L21 3 M17 7l3 3"},
		{"folder", "M3 6h7l2 3h9v11H3z"},
		{"cloud", "M7 18a5 5 0 1 1 0-10 6 6 0 0 1 11 1 4.5 4.5 0 0 1 0 9z"},
		{"box", "M12 2 3 7v10l9 5 9-5V7z M3 7l9 5 9-5 M12 12v10"},
		{"power", "M12 2v10 M6 5a9 9 0 1 0 12 0"},
		{"link", "M10 14l4-4 M8 16l-2 2a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0 M16 8l2-2a4 4 0 0 1 6 6l-4 4a4 4 0 0 1-6 0"},
		{"image", "M3 3h18v18H3z M3 17l6-6 4 4 3-3 5 5 M15 7h.01"},
		{"menu", "M4 6h16 M4 12h16 M4 18h16"},
		{"chevron", "m9 5 7 7-7 7"},
		{"collapse", "M3 3h18v18H3z M8 3v18 M16 9l-3 3 3 3"},
		{"close", "m6 6 12 12 M18 6 6 18"},
	}
	out := make([]iconlibrary.Builtin, 0, len(shapes))
	for _, s := range shapes {
		a, e := iconlibrary.Normalize([]byte(`<svg viewBox="0 0 24 24" fill="none" stroke="#334155" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="` + s.path + `"/></svg>`))
		if e != nil {
			return nil, e
		}
		out = append(out, iconlibrary.Builtin{ID: "builtin-" + s.id, Name: s.id, Tags: []string{"Happy"}, Asset: a, Provenance: "Happy web/src/NavigationIcon.vue"})
	}
	return out, nil
}
