//go:build !linux

package probe

// DefaultInterface на не-Linux системах не определяется: утилита там
// работает без привязки к интерфейсу, и пустая строка означает «как ядро
// решит само».
func DefaultInterface() string {
	return ""
}
