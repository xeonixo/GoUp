package httpserver

// csvTextCell prefixes a text cell that a spreadsheet program would read as a
// formula with a single quote, so it stays plain text. Only call it for
// user-controlled text, never for numbers, dates or percentages.
func csvTextCell(value string) string {
	if value == "" {
		return value
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}
