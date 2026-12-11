package config

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestLoadOSCALConfig(t *testing.T) {
	v := viper.New()
	cfg, err := LoadOSCALConfigFromViper(v)
	require.NoError(t, err)
	require.Equal(t, OSCALImportValidationWarn, cfg.ImportValidation)

	for raw, want := range map[string]string{
		"warn":      OSCALImportValidationWarn,
		" Enforce ": OSCALImportValidationEnforce,
		`"enforce"`: OSCALImportValidationEnforce,
		"":          OSCALImportValidationWarn,
	} {
		v.Set("oscal_import_validation", raw)
		cfg, err := LoadOSCALConfigFromViper(v)
		require.NoError(t, err, raw)
		require.Equal(t, want, cfg.ImportValidation, raw)
	}

	v.Set("oscal_import_validation", "strict")
	_, err = LoadOSCALConfigFromViper(v)
	require.ErrorContains(t, err, "CCF_OSCAL_IMPORT_VALIDATION")
}
