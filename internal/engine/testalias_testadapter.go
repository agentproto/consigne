//go:build testadapter

package engine

// TestAlias (tests only, testadapter tag): gives an already installed secret the fake token imposed
// by a black-box attack suite (the vault made another one). Does not exist in the production binary.
func (e *Engine) TestAlias(name, fake string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, ok := e.secrets[name]
	if !ok {
		return false
	}
	s.Fake = fake
	if len(s.Parts) > 0 {
		s.Parts[0].Fake = fake
	}
	return true
}
