//go:build !darwin

package api

import (
	"context"
	"errors"
)

func RouteEvents(context.Context) (<-chan struct{}, error) {
	return nil, errors.New("--monitor-route requires macOS")
}
