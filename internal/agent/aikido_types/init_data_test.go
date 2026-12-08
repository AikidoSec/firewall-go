package aikido_types

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCloudConfigData_UpdatedAt(t *testing.T) {
	config := &CloudConfigData{
		ConfigUpdatedAt: 1701388800, // 2023-12-01 00:00:00 UTC
	}

	result := config.UpdatedAt()
	expected := time.Date(2023, time.December, 1, 0, 0, 0, 0, time.UTC)

	assert.Equal(t, expected, result.UTC())
}
