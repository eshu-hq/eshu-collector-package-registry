// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"slices"
	"strconv"
	"strings"
)

type parsedVersion struct {
	valid      bool
	epoch      int64
	numbers    []int64
	stageRank  int // -2 dev/snapshot, -1 prerelease, 0 stable, 1 post/sp
	prerelease []prereleaseToken
}

type prereleaseToken struct {
	isNum bool
	num   int64
	text  string
}

// rankVersionsForBounding orders candidate versions newest-first by semver and
// publish timestamp while preserving pinned/dist-tag targets within limit.
func rankVersionsForBounding(
	versions []PackageVersionObservation,
	limit int,
) ([]PackageVersionObservation, int) {
	if limit <= 0 || len(versions) == 0 {
		return nil, len(versions)
	}
	if len(versions) <= limit {
		sorted := slices.Clone(versions)
		sortVersionObservationsDesc(sorted)
		return sorted, 0
	}

	pinned := make([]PackageVersionObservation, 0)
	regular := make([]PackageVersionObservation, 0, len(versions))
	for _, observation := range versions {
		if observation.Pinned || observation.IsLatestTag {
			pinned = append(pinned, observation)
			continue
		}
		regular = append(regular, observation)
	}

	slices.SortStableFunc(pinned, func(a, b PackageVersionObservation) int {
		if a.IsLatestTag != b.IsLatestTag {
			if a.IsLatestTag {
				return -1
			}
			return 1
		}
		return compareVersionObservationsDesc(a, b)
	})
	sortVersionObservationsDesc(regular)

	selected := make([]PackageVersionObservation, 0, limit)
	for _, observation := range pinned {
		if len(selected) >= limit {
			break
		}
		selected = append(selected, observation)
	}
	for _, observation := range regular {
		if len(selected) >= limit {
			break
		}
		selected = append(selected, observation)
	}
	sortVersionObservationsDesc(selected)
	return selected, len(versions) - len(selected)
}

func sortVersionObservationsDesc(versions []PackageVersionObservation) {
	slices.SortStableFunc(versions, compareVersionObservationsDesc)
}

func compareVersionObservationsDesc(a, b PackageVersionObservation) int {
	pa := parseVersionForSort(a.Version)
	pb := parseVersionForSort(b.Version)
	if pa.valid != pb.valid {
		if pa.valid {
			return -1
		}
		return 1
	}
	if pa.valid && pb.valid {
		if cmp := compareParsedVersions(pa, pb); cmp != 0 {
			return -cmp
		}
	}
	if !a.PublishedAt.Equal(b.PublishedAt) {
		if a.PublishedAt.After(b.PublishedAt) {
			return -1
		}
		return 1
	}
	if a.Version != b.Version {
		if a.Version > b.Version {
			return -1
		}
		return 1
	}
	return 0
}

func compareParsedVersions(a, b parsedVersion) int {
	if a.epoch != b.epoch {
		if a.epoch < b.epoch {
			return -1
		}
		return 1
	}
	maxLen := max(len(a.numbers), len(b.numbers))
	for i := range maxLen {
		var av, bv int64
		if i < len(a.numbers) {
			av = a.numbers[i]
		}
		if i < len(b.numbers) {
			bv = b.numbers[i]
		}
		if av != bv {
			if av < bv {
				return -1
			}
			return 1
		}
	}
	if a.stageRank != b.stageRank {
		if a.stageRank < b.stageRank {
			return -1
		}
		return 1
	}
	minTokens := min(len(a.prerelease), len(b.prerelease))
	for i := range minTokens {
		ta, tb := a.prerelease[i], b.prerelease[i]
		if ta.isNum != tb.isNum {
			if isDevPrereleaseToken(ta) {
				return -1
			}
			if isDevPrereleaseToken(tb) {
				return 1
			}
			if ta.isNum {
				return -1
			}
			return 1
		}
		if ta.isNum {
			if ta.num != tb.num {
				if ta.num < tb.num {
					return -1
				}
				return 1
			}
			continue
		}
		if ta.text != tb.text {
			if ra, rb := prereleaseWordRank(ta.text), prereleaseWordRank(tb.text); ra != rb {
				if ra < rb {
					return -1
				}
				return 1
			}
			if ta.text < tb.text {
				return -1
			}
			return 1
		}
	}
	if len(a.prerelease) != len(b.prerelease) {
		if len(a.prerelease) < len(b.prerelease) {
			if isDevPrereleaseToken(b.prerelease[len(a.prerelease)]) {
				return 1
			}
			return -1
		}
		if isDevPrereleaseToken(a.prerelease[len(b.prerelease)]) {
			return -1
		}
		return 1
	}
	return 0
}

func isDevPrereleaseToken(tok prereleaseToken) bool {
	return !tok.isNum && (tok.text == "dev" || tok.text == "snapshot")
}

func prereleaseWordRank(word string) int {
	switch strings.ToLower(word) {
	case "snapshot":
		return -3
	case "dev":
		return -2
	case "a", "alpha":
		return -1
	case "b", "beta":
		return 0
	case "c", "rc", "cr", "pre", "preview":
		return 1
	case "post", "sp":
		return 2
	default:
		return 0
	}
}

func parseVersionForSort(raw string) parsedVersion {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedVersion{}
	}
	if (trimmed[0] == 'v' || trimmed[0] == 'V') && len(trimmed) > 1 && trimmed[1] >= '0' && trimmed[1] <= '9' {
		trimmed = trimmed[1:]
	}
	if plus := strings.IndexByte(trimmed, '+'); plus >= 0 {
		trimmed = trimmed[:plus]
	}

	core := trimmed
	pre := ""
	if dash := strings.IndexByte(trimmed, '-'); dash >= 0 {
		core = trimmed[:dash]
		pre = trimmed[dash+1:]
	}

	// Handle PEP440 epoch (e.g. 1!1.0.0) as the highest precedence tier.
	var epoch int64
	if bang := strings.IndexByte(core, '!'); bang >= 0 {
		if bang == 0 {
			return parsedVersion{}
		}
		parsedEpoch, err := strconv.ParseInt(core[:bang], 10, 64)
		if err != nil || parsedEpoch < 0 {
			return parsedVersion{}
		}
		epoch = parsedEpoch
		core = core[bang+1:]
	}

	// Split PEP440 suffixes and dotted Maven/release qualifiers (e.g. 1.2.3rc1,
	// 1.0a1.dev0, 1.2.3.post1, 5.6.15.Final) from the numeric core.
	corePart, pepSuffix := splitPEPSuffix(core)
	if pepSuffix != "" && pre == "" {
		pre = pepSuffix
	} else if pepSuffix != "" {
		pre = pepSuffix + "." + pre
	}

	segments := strings.Split(corePart, ".")
	if len(segments) == 0 {
		return parsedVersion{}
	}
	numbers := make([]int64, 0, len(segments))
	for _, seg := range segments {
		if seg == "" {
			return parsedVersion{}
		}
		val, err := strconv.ParseInt(seg, 10, 64)
		if err != nil {
			return parsedVersion{}
		}
		numbers = append(numbers, val)
	}

	stageRank := 0
	var tokens []prereleaseToken
	if pre != "" {
		tokens = tokenizePrerelease(pre)
		if len(tokens) > 0 && !tokens[0].isNum {
			switch tokens[0].text {
			case "final", "ga", "release":
				tokens = tokens[1:]
			}
		}
		stageRank = classifyStageRank(tokens)
	}
	return parsedVersion{
		valid:      true,
		epoch:      epoch,
		numbers:    numbers,
		stageRank:  stageRank,
		prerelease: tokens,
	}
}

func splitPEPSuffix(core string) (string, string) {
	if core == "" {
		return "", ""
	}
	segments := strings.Split(core, ".")
	for _, seg := range segments {
		if seg == "" {
			return core, ""
		}
	}
	numericEnd := 0
	for numericEnd < len(segments) && isAllDigitsASCII(segments[numericEnd]) {
		numericEnd++
	}
	if numericEnd == len(segments) {
		return core, ""
	}
	firstNonNum := segments[numericEnd]
	digitPrefixLen := 0
	for digitPrefixLen < len(firstNonNum) && firstNonNum[digitPrefixLen] >= '0' && firstNonNum[digitPrefixLen] <= '9' {
		digitPrefixLen++
	}
	if digitPrefixLen > 0 {
		coreParts := make([]string, 0, numericEnd+1)
		coreParts = append(coreParts, segments[:numericEnd]...)
		coreParts = append(coreParts, firstNonNum[:digitPrefixLen])
		suffixParts := make([]string, 0, len(segments)-numericEnd)
		suffixParts = append(suffixParts, firstNonNum[digitPrefixLen:])
		suffixParts = append(suffixParts, segments[numericEnd+1:]...)
		return strings.Join(coreParts, "."), strings.Join(suffixParts, ".")
	}
	if numericEnd == 0 {
		return core, ""
	}
	return strings.Join(segments[:numericEnd], "."), strings.Join(segments[numericEnd:], ".")
}

func isAllDigitsASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isDigitsOrDots(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return !strings.HasSuffix(s, ".")
}

func tokenizePrerelease(pre string) []prereleaseToken {
	parts := strings.FieldsFunc(pre, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	tokens := make([]prereleaseToken, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		// Split alpha/num transitions like rc1 -> ["rc", "1"]
		start := 0
		isDigit := part[0] >= '0' && part[0] <= '9'
		for i := 1; i <= len(part); i++ {
			curDigit := false
			if i < len(part) {
				curDigit = part[i] >= '0' && part[i] <= '9'
			}
			if i == len(part) || curDigit != isDigit {
				sub := part[start:i]
				if isDigit {
					num, err := strconv.ParseInt(sub, 10, 64)
					if err == nil {
						tokens = append(tokens, prereleaseToken{isNum: true, num: num})
					} else {
						tokens = append(tokens, prereleaseToken{text: strings.ToLower(sub)})
					}
				} else {
					tokens = append(tokens, prereleaseToken{text: strings.ToLower(sub)})
				}
				start = i
				isDigit = curDigit
			}
		}
	}
	return tokens
}

func classifyStageRank(tokens []prereleaseToken) int {
	if len(tokens) == 0 {
		return 0
	}
	if !tokens[0].isNum {
		switch tokens[0].text {
		case "post", "sp":
			return 1
		case "final", "ga", "release":
			return 0
		case "dev", "snapshot":
			return -2
		}
	}
	return -1
}
