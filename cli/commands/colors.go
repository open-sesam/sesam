package commands

// ANSI palette indices instead of RGB. The terminal theme picks the actual colour, so
// it suits a light or dark background alike. Bright variants are left out (bar
// grey), as many light themes make them unreadable.
const (
	colorRed    = "1"
	colorGreen  = "2"
	colorYellow = "3"
	colorBlue   = "4"
	colorGrey   = "8"
)
