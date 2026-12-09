package sweetcookie

import "strconv"

func dedupeCookies(cookies []Cookie) []Cookie {
	if len(cookies) == 0 {
		return nil
	}

	merged := make(map[string]int, len(cookies))
	out := make([]Cookie, 0, len(cookies))
	for _, c := range cookies {
		key := cookieDedupeKey(c)
		idx, ok := merged[key]
		if !ok {
			merged[key] = len(out)
			out = append(out, c)
			continue
		}
		// A normal request sends the cookie that has no partition.
		// A longer-lived partitioned row must not take its place.
		if out[idx].partitionKey != "" && c.partitionKey == "" {
			out[idx] = c
		}
	}
	return out
}

func cookieDedupeKey(c Cookie) string {
	key := c.Name + "\x00" + c.Domain + "\x00" + c.Path + "\x00" + strconv.Itoa(c.Container.ID)
	if c.Container.ID != 0 {
		containerScope := c.Source.StorePath
		if containerScope == "" {
			containerScope = c.Source.Profile
		}
		key += "\x00" + containerScope
	}
	return key
}
