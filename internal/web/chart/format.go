package chart

import (
	"math"
	"strconv"
	"strings"
)

// format implements Format for a finite v.
func format(v float64, u Unit) string {
	if v < 0 {
		s := magnitude(-v, u)
		if strings.ContainsAny(s, "123456789") {
			return "-" + s
		}
		return s
	}
	return magnitude(v, u)
}

// magnitude formats a v of zero or more.
func magnitude(v float64, u Unit) string {
	switch u {
	case UnitSeconds:
		switch {
		case v == 0:
			return "0 ms"
		case v < 1:
			return short(v*1000) + " ms"
		case v < 60:
			return short(v) + " s"
		case v < 3600:
			return short(v/60) + " min"
		}
		return short(v/3600) + " h"
	case UnitBytes:
		if v < 1000 {
			return grouped(v, 0) + " B"
		}
		units := []string{"kB", "MB", "GB", "TB", "PB"}
		i := 0
		v /= 1000
		for v >= 999.5 && i < len(units)-1 {
			v /= 1000
			i++
		}
		return short(v) + " " + units[i]
	case UnitRatio:
		return trimmed(math.Min(v, maxAbs)*100, 2) + "%"
	case UnitLoad:
		return strconv.FormatFloat(v, 'f', 2, 64)
	}
	// UnitCount: whole numbers are grouped; a fraction (a rate, an average)
	// keeps one decimal below 10.
	if v < 10 && v != math.Trunc(v) {
		return trimmed(v, 1)
	}
	return grouped(v, 0)
}

// short writes v with one decimal below 10 and none from there: "4.2", "42".
func short(v float64) string {
	if math.Round(v*10)/10 < 10 {
		return trimmed(v, 1)
	}
	return grouped(v, 0)
}

// trimmed writes v with up to prec decimals, dropping trailing zeros.
func trimmed(v float64, prec int) string {
	s := strconv.FormatFloat(v, 'f', prec, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	if s == "-0" {
		s = "0"
	}
	return s
}

// grouped writes v rounded to prec decimals with thousands separators.
func grouped(v float64, prec int) string {
	s := strconv.FormatFloat(v, 'f', prec, 64)
	whole, frac, _ := strings.Cut(s, ".")
	var b strings.Builder
	for i, c := range whole {
		if i > 0 && (len(whole)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if frac != "" {
		b.WriteString("." + frac)
	}
	return b.String()
}
