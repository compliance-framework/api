package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// OSCAL import validation modes (CCF_OSCAL_IMPORT_VALIDATION).
const (
	// OSCALImportValidationWarn imports a document that fails OSCAL 1.1.3 schema
	// validation and reports its problems.
	OSCALImportValidationWarn = "warn"
	// OSCALImportValidationEnforce rejects a document that fails OSCAL 1.1.3 schema
	// validation.
	OSCALImportValidationEnforce = "enforce"
)

// OSCALConfig configures OSCAL import and export.
type OSCALConfig struct {
	// ImportValidation is what an OSCAL import does with a document that fails schema
	// validation: OSCALImportValidationWarn (the default) or OSCALImportValidationEnforce.
	ImportValidation string
}

func LoadOSCALConfig() (*OSCALConfig, error) {
	return LoadOSCALConfigFromViper(viper.GetViper())
}

func LoadOSCALConfigFromViper(v *viper.Viper) (*OSCALConfig, error) {
	cfg := &OSCALConfig{ImportValidation: OSCALImportValidationWarn}
	mode := strings.ToLower(strings.TrimSpace(stripQuotes(v.GetString("oscal_import_validation"))))
	switch mode {
	case "":
	case OSCALImportValidationWarn, OSCALImportValidationEnforce:
		cfg.ImportValidation = mode
	default:
		return cfg, fmt.Errorf("CCF_OSCAL_IMPORT_VALIDATION must be %q or %q, got %q",
			OSCALImportValidationWarn, OSCALImportValidationEnforce, mode)
	}
	return cfg, nil
}

// OSCALImportValidation is CCF_OSCAL_IMPORT_VALIDATION: OSCALImportValidationWarn unless
// the configuration says otherwise.
func (c *Config) OSCALImportValidation() string {
	if c == nil || c.OSCAL == nil || c.OSCAL.ImportValidation == "" {
		return OSCALImportValidationWarn
	}
	return c.OSCAL.ImportValidation
}
