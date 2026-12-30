package pool

type nopPoolLogger struct{}

func (nopPoolLogger) Debug(args ...any) {}
func (nopPoolLogger) Info(args ...any)  {}
func (nopPoolLogger) Warn(args ...any)  {}
