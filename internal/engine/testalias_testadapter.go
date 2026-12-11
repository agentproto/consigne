//go:build testadapter

package engine

// TestAlias (essais seulement, étiquette testadapter) : donne à un secret déjà installé le faux jeton imposé
// par une suite d'attaques en boîte noire (le coffre en a fabriqué un autre). N'existe pas dans le binaire de production.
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
