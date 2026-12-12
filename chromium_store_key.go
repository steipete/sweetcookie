package sweetcookie

import "fmt"

func chromiumMasterKeys(stores []chromiumStore, load func(userDataDir string) ([]byte, error)) (map[string][]byte, []string) {
	keys := make(map[string][]byte)
	var warnings []string
	seen := make(map[string]struct{}, len(stores))
	for _, st := range stores {
		dir := st.userData
		if dir == "" {
			continue
		}
		if _, ok := seen[dir]; ok {
			continue
		}
		seen[dir] = struct{}{}
		if load == nil {
			warnings = append(warnings, fmt.Sprintf("sweetcookie: master key read failed (%s): no loader", dir))
			continue
		}
		key, err := load(dir)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("sweetcookie: master key read failed (%s): %v", dir, err))
			continue
		}
		copied := make([]byte, len(key))
		copy(copied, key)
		keys[dir] = copied
	}
	return keys, warnings
}

func decryptChromiumWithStoreKey(keys map[string][]byte, userDataDir string, encrypted []byte, metaVersion int64) ([]byte, bool) {
	key := keys[userDataDir]
	if len(key) == 0 {
		return nil, false
	}
	plain, err := chromiumDecryptAES256GCM(encrypted, key, metaVersion)
	if err != nil {
		return nil, false
	}
	return plain, true
}
