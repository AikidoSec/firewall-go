package agent

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AikidoSec/firewall-go/internal/agent/aikido_types"
	"github.com/AikidoSec/firewall-go/internal/agent/cloud"
	"github.com/AikidoSec/firewall-go/internal/agent/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type updatingMockCloudClient struct {
	fetchConfigUpdatedAt time.Time
	fetchConfigResult    *aikido_types.CloudConfigData
	fetchConfigErr       error
	fetchConfigCallCount int
	fetchListsResult     *aikido_types.ListsConfigData
	fetchListsErr        error
	heartbeatResult      *aikido_types.CloudConfigData
	heartbeatErr         error
	heartbeatCalled      bool
	heartbeatFn          func(ctx context.Context) (*aikido_types.CloudConfigData, error)
	subscribeFn          func(ctx context.Context, onUpdate func(int64)) error
}

func (m *updatingMockCloudClient) SendStartEvent(agentInfo cloud.AgentInfo) (*aikido_types.CloudConfigData, error) {
	return nil, nil
}
func (m *updatingMockCloudClient) SendHeartbeatEvent(ctx context.Context, agentInfo cloud.AgentInfo, data cloud.HeartbeatData) (*aikido_types.CloudConfigData, error) {
	m.heartbeatCalled = true
	if m.heartbeatFn != nil {
		return m.heartbeatFn(ctx)
	}
	return m.heartbeatResult, m.heartbeatErr
}
func (m *updatingMockCloudClient) FetchConfigUpdatedAt() time.Time {
	return m.fetchConfigUpdatedAt
}
func (m *updatingMockCloudClient) FetchConfig() (*aikido_types.CloudConfigData, error) {
	m.fetchConfigCallCount++
	return m.fetchConfigResult, m.fetchConfigErr
}
func (m *updatingMockCloudClient) FetchListsConfig() (*aikido_types.ListsConfigData, error) {
	if m.fetchListsResult != nil {
		return m.fetchListsResult, m.fetchListsErr
	}
	return &aikido_types.ListsConfigData{Success: true}, nil
}
func (m *updatingMockCloudClient) SendAttackDetectedEvent(agentInfo cloud.AgentInfo, request aikido_types.RequestInfo, attack aikido_types.AttackDetails) {
}
func (m *updatingMockCloudClient) SendAttackWaveDetectedEvent(agentInfo cloud.AgentInfo, req cloud.AttackWaveRequestInfo, attack cloud.AttackWaveDetails) {
}
func (m *updatingMockCloudClient) SendCustomEvent(agentInfo cloud.AgentInfo, request aikido_types.RequestInfo, name string, user *aikido_types.User) {
}
func (m *updatingMockCloudClient) SubscribeToConfigUpdates(ctx context.Context, onUpdate func(int64)) error {
	if m.subscribeFn != nil {
		return m.subscribeFn(ctx, onUpdate)
	}
	return nil
}

func resetHeartbeatSchedule(t *testing.T) {
	t.Helper()
	origCounter := heartbeatCounter.Load()
	origInterval := steadyHeartbeatInterval.Load()
	heartbeatCounter.Store(0)
	steadyHeartbeatInterval.Store(int64(defaultHeartbeatInterval))

	t.Cleanup(func() {
		heartbeatCounter.Store(origCounter)
		steadyHeartbeatInterval.Store(origInterval)
	})
}

func resetConfigRefreshThrottle(t *testing.T) {
	t.Helper()
	original := lastConfigRefreshAttemptAt.Load()
	lastConfigRefreshAttemptAt.Store(0)

	t.Cleanup(func() { lastConfigRefreshAttemptAt.Store(original) })
}

func TestHeartbeatInterval(t *testing.T) {
	resetHeartbeatSchedule(t)

	t.Run("returns 30 seconds for the first heartbeat", func(t *testing.T) {
		heartbeatCounter.Store(0)

		assert.Equal(t, 30*time.Second, heartbeatInterval())
	})

	t.Run("returns 2 minutes for the second heartbeat", func(t *testing.T) {
		heartbeatCounter.Store(1)

		assert.Equal(t, 2*time.Minute, heartbeatInterval())
	})

	t.Run("returns the steady-state interval from the third heartbeat onward", func(t *testing.T) {
		heartbeatCounter.Store(2)
		steadyHeartbeatInterval.Store(int64(5 * time.Minute))

		assert.Equal(t, 5*time.Minute, heartbeatInterval())

		heartbeatCounter.Store(10)

		assert.Equal(t, 5*time.Minute, heartbeatInterval())
	})
}

func TestAdvanceHeartbeatSchedule(t *testing.T) {
	resetHeartbeatSchedule(t)

	t.Run("increments the counter on every call, regardless of send outcome", func(t *testing.T) {
		heartbeatCounter.Store(0)

		advanceHeartbeatSchedule()
		assert.Equal(t, int64(1), heartbeatCounter.Load())

		advanceHeartbeatSchedule()
		assert.Equal(t, int64(2), heartbeatCounter.Load())
	})
}

func TestUpdateSteadyHeartbeatInterval(t *testing.T) {
	resetHeartbeatSchedule(t)

	t.Run("ignores intervals below the minimum", func(t *testing.T) {
		steadyHeartbeatInterval.Store(int64(10 * time.Minute))

		updateSteadyHeartbeatInterval(60000)

		assert.Equal(t, 10*time.Minute, time.Duration(steadyHeartbeatInterval.Load()))
	})

	t.Run("applies intervals at or above the minimum", func(t *testing.T) {
		updateSteadyHeartbeatInterval(300000)

		assert.Equal(t, 300000*time.Millisecond, time.Duration(steadyHeartbeatInterval.Load()))
	})
}

func TestResetHeartbeatTicker(t *testing.T) {
	t.Run("does not panic when heartbeatRoutine is nil", func(t *testing.T) {
		original := heartbeatRoutine
		heartbeatRoutine = nil
		t.Cleanup(func() { heartbeatRoutine = original })

		assert.NotPanics(t, func() {
			resetHeartbeatTicker(5 * time.Minute)
		})
	})

	t.Run("does not panic with zero interval", func(t *testing.T) {
		original := heartbeatRoutine
		heartbeatRoutine = nil
		t.Cleanup(func() { heartbeatRoutine = original })

		assert.NotPanics(t, func() {
			resetHeartbeatTicker(0)
		})
	})
}

func TestStopPolling(t *testing.T) {
	t.Run("does not panic when routines are nil", func(t *testing.T) {
		originalHb := heartbeatRoutine
		originalCp := configPollingRoutine
		originalSq := sidequestPollingRoutine
		heartbeatRoutine = nil
		configPollingRoutine = nil
		sidequestPollingRoutine = nil
		t.Cleanup(func() {
			heartbeatRoutine = originalHb
			configPollingRoutine = originalCp
			sidequestPollingRoutine = originalSq
		})

		assert.NotPanics(t, func() {
			stopPolling()
		})
	})
}

func TestRefreshCloudConfig(t *testing.T) {
	err := config.Init(&aikido_types.EnvironmentConfigData{}, &aikido_types.AikidoConfigData{LogLevel: "ERROR"})
	require.NoError(t, err)

	t.Run("does nothing when cloud client is nil", func(t *testing.T) {
		original := GetCloudClient()
		SetCloudClient(nil)
		t.Cleanup(func() { SetCloudClient(original) })

		assert.NotPanics(t, func() {
			refreshCloudConfig()
		})
	})

	t.Run("does nothing when config has not been updated", func(t *testing.T) {
		mock := &updatingMockCloudClient{
			fetchConfigUpdatedAt: time.Time{}, // zero time, not newer
		}
		original := GetCloudClient()
		SetCloudClient(mock)
		t.Cleanup(func() { SetCloudClient(original) })

		assert.NotPanics(t, func() {
			refreshCloudConfig()
		})
	})

	t.Run("fetches config when updated", func(t *testing.T) {
		updatedAt := time.Now().Add(time.Hour).Truncate(time.Second)
		config.UpdateServiceConfig(&aikido_types.CloudConfigData{ConfigUpdatedAt: updatedAt.Unix() - 1}, &aikido_types.ListsConfigData{})
		t.Cleanup(func() {
			config.UpdateServiceConfig(&aikido_types.CloudConfigData{}, &aikido_types.ListsConfigData{})
		})
		mock := &updatingMockCloudClient{
			fetchConfigUpdatedAt: updatedAt,
			fetchConfigResult: &aikido_types.CloudConfigData{
				ConfigUpdatedAt: updatedAt.Unix(),
			},
		}
		original := GetCloudClient()
		SetCloudClient(mock)
		t.Cleanup(func() { SetCloudClient(original) })

		refreshCloudConfig()
		assert.Equal(t, 1, mock.fetchConfigCallCount)
		assert.Equal(t, updatedAt, config.GetCloudConfigUpdatedAt())

		refreshCloudConfig()
		assert.Equal(t, 1, mock.fetchConfigCallCount, "unchanged config should not be fetched again")
	})
}

func TestSendHeartbeatEvent(t *testing.T) {
	err := config.Init(&aikido_types.EnvironmentConfigData{}, &aikido_types.AikidoConfigData{LogLevel: "ERROR"})
	require.NoError(t, err)

	t.Run("does nothing when cloud client is nil", func(t *testing.T) {
		original := GetCloudClient()
		SetCloudClient(nil)
		t.Cleanup(func() { SetCloudClient(original) })

		assert.NotPanics(t, func() {
			sendHeartbeatEvent(context.Background())
		})
	})

	t.Run("sends heartbeat event", func(t *testing.T) {
		mock := &updatingMockCloudClient{
			heartbeatResult: &aikido_types.CloudConfigData{
				ConfigUpdatedAt: time.Now().Add(time.Hour).Unix(),
			},
		}
		original := GetCloudClient()
		SetCloudClient(mock)
		t.Cleanup(func() { SetCloudClient(original) })

		sendHeartbeatEvent(context.Background())
		assert.True(t, mock.heartbeatCalled)
	})
}

func TestRefreshCloudConfigIfNewer(t *testing.T) {
	err := config.Init(&aikido_types.EnvironmentConfigData{}, &aikido_types.AikidoConfigData{LogLevel: "ERROR"})
	require.NoError(t, err)

	t.Run("does nothing when client is nil", func(t *testing.T) {
		original := GetCloudClient()
		SetCloudClient(nil)
		t.Cleanup(func() { SetCloudClient(original) })

		assert.NotPanics(t, func() {
			refreshCloudConfigIfNewer(time.Now().Add(time.Hour).Unix())
		})
	})

	resetConfigUpdatedAt := func(t *testing.T) {
		t.Helper()
		config.UpdateServiceConfig(&aikido_types.CloudConfigData{ConfigUpdatedAt: 0}, &aikido_types.ListsConfigData{})
	}

	t.Run("skips fetch when timestamp is not newer than stored", func(t *testing.T) {
		futureTs := time.Now().Add(time.Hour).Unix()
		config.UpdateServiceConfig(
			&aikido_types.CloudConfigData{ConfigUpdatedAt: futureTs},
			&aikido_types.ListsConfigData{},
		)
		t.Cleanup(func() { resetConfigUpdatedAt(t) })

		mock := &updatingMockCloudClient{}
		original := GetCloudClient()
		SetCloudClient(mock)
		t.Cleanup(func() { SetCloudClient(original) })

		refreshCloudConfigIfNewer(futureTs - 1)
		refreshCloudConfigIfNewer(futureTs)
		assert.Equal(t, 0, mock.fetchConfigCallCount)
	})

	t.Run("fetches and applies config when timestamp is newer", func(t *testing.T) {
		updatedAt := time.Now().Unix()
		config.UpdateServiceConfig(&aikido_types.CloudConfigData{ConfigUpdatedAt: updatedAt - 1}, &aikido_types.ListsConfigData{})
		t.Cleanup(func() { resetConfigUpdatedAt(t) })
		resetConfigRefreshThrottle(t)

		mock := &updatingMockCloudClient{
			fetchConfigResult: &aikido_types.CloudConfigData{
				ConfigUpdatedAt: updatedAt,
			},
		}
		original := GetCloudClient()
		SetCloudClient(mock)
		t.Cleanup(func() { SetCloudClient(original) })

		refreshCloudConfigIfNewer(updatedAt)
		assert.Equal(t, 1, mock.fetchConfigCallCount)
		assert.Equal(t, time.Unix(updatedAt, 0), config.GetCloudConfigUpdatedAt())
	})

	t.Run("does not panic on fetch error", func(t *testing.T) {
		resetConfigUpdatedAt(t)
		resetConfigRefreshThrottle(t)

		mock := &updatingMockCloudClient{
			fetchConfigErr: errors.New("network error"),
		}
		original := GetCloudClient()
		SetCloudClient(mock)
		t.Cleanup(func() { SetCloudClient(original) })

		assert.NotPanics(t, func() {
			refreshCloudConfigIfNewer(time.Now().Add(time.Hour).Unix())
		})
		assert.Equal(t, 1, mock.fetchConfigCallCount)
	})

	t.Run("ignores refresh attempts that arrive within the throttle window", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			resetConfigUpdatedAt(t)
			resetConfigRefreshThrottle(t)

			mock := &updatingMockCloudClient{
				fetchConfigResult: &aikido_types.CloudConfigData{
					ConfigUpdatedAt: time.Now().Add(time.Hour).Unix(),
				},
			}
			original := GetCloudClient()
			SetCloudClient(mock)
			t.Cleanup(func() { SetCloudClient(original) })

			refreshCloudConfigIfNewer(time.Now().Add(time.Hour).Unix())
			assert.Equal(t, 1, mock.fetchConfigCallCount)

			refreshCloudConfigIfNewer(time.Now().Add(2 * time.Hour).Unix())
			assert.Equal(t, 1, mock.fetchConfigCallCount, "second refresh within throttle window should be skipped")

			time.Sleep(configRefreshThrottle)

			refreshCloudConfigIfNewer(time.Now().Add(2 * time.Hour).Unix())
			assert.Equal(t, 2, mock.fetchConfigCallCount, "refresh after throttle window should proceed")
		})
	})
}

func TestRunSSESubscription(t *testing.T) {
	t.Run("exits when context is cancelled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			mock := &updatingMockCloudClient{
				subscribeFn: func(ctx context.Context, _ func(int64)) error {
					<-ctx.Done()
					return ctx.Err()
				},
			}
			original := GetCloudClient()
			SetCloudClient(mock)
			t.Cleanup(func() { SetCloudClient(original) })

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				runSSESubscription(ctx)
			}()

			synctest.Wait()
			cancel()
			<-done
		})
	})

	t.Run("exits immediately on non-retryable error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			mock := &updatingMockCloudClient{
				subscribeFn: func(_ context.Context, _ func(int64)) error {
					return cloud.ErrNotRetryable
				},
			}
			original := GetCloudClient()
			SetCloudClient(mock)
			t.Cleanup(func() { SetCloudClient(original) })

			done := make(chan struct{})
			go func() {
				defer close(done)
				runSSESubscription(context.Background())
			}()

			<-done
		})
	})

	t.Run("reconnects after transient error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			callCount := 0
			mock := &updatingMockCloudClient{
				subscribeFn: func(_ context.Context, _ func(int64)) error {
					callCount++
					if callCount == 1 {
						return errors.New("transient error")
					}
					return cloud.ErrNotRetryable
				},
			}
			original := GetCloudClient()
			SetCloudClient(mock)
			t.Cleanup(func() { SetCloudClient(original) })

			done := make(chan struct{})
			go func() {
				defer close(done)
				runSSESubscription(context.Background())
			}()

			<-done
			assert.Equal(t, 2, callCount)
		})
	})

	t.Run("reconnects on clean close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			callCount := 0
			mock := &updatingMockCloudClient{
				subscribeFn: func(_ context.Context, _ func(int64)) error {
					callCount++
					if callCount == 1 {
						return nil
					}
					return cloud.ErrNotRetryable
				},
			}
			original := GetCloudClient()
			SetCloudClient(mock)
			t.Cleanup(func() { SetCloudClient(original) })

			done := make(chan struct{})
			go func() {
				defer close(done)
				runSSESubscription(context.Background())
			}()

			<-done
			assert.Equal(t, 2, callCount)
		})
	})

	t.Run("exits during nil-client backoff wait when context is cancelled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			original := GetCloudClient()
			SetCloudClient(nil)
			t.Cleanup(func() { SetCloudClient(original) })

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				runSSESubscription(ctx)
			}()

			synctest.Wait()
			cancel()
			<-done
		})
	})
}
