package manifest

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	ErrInvalidParameterType = errors.New("parameters: invalid parameter type")
	ErrMissingRequiredParam = errors.New("parameters: missing required parameter")
	ErrConstraintViolation  = errors.New("parameters: constraint violation")
	ErrCommandInjectionRisk = errors.New("parameters: command injection risk detected")
)

// Dangerous shell meta-characters forbidden in string parameters to prevent injection.
var dangerousShellChars = []string{";", "&", "|", "`", "$", "(", ")", "\n", "\r", "<", ">", "\x00"}

// ParameterSpec defines the strict type, default value, and constraints for a plugin parameter.
type ParameterSpec struct {
	Type          string   `yaml:"type" json:"type"` // "string", "integer", "boolean", "enum", "cidr", "ip"
	Description   string   `yaml:"description" json:"description"`
	Default       any      `yaml:"default,omitempty" json:"default,omitempty"`
	Required      bool     `yaml:"required,omitempty" json:"required,omitempty"`
	Min           *float64 `yaml:"min,omitempty" json:"min,omitempty"`
	Max           *float64 `yaml:"max,omitempty" json:"max,omitempty"`
	Regex         string   `yaml:"regex,omitempty" json:"regex,omitempty"`
	AllowedValues []string `yaml:"allowed_values,omitempty" json:"allowed_values,omitempty"`
}

// CheckShellSafety inspects string input for dangerous shell metacharacters and control codes.
func CheckShellSafety(val string) error {
	for _, ch := range dangerousShellChars {
		if strings.Contains(val, ch) {
			return fmt.Errorf("%w: parameter contains forbidden character '%s'", ErrCommandInjectionRisk, ch)
		}
	}
	return nil
}

// ValidateParameters checks all inputs against the provided schema map.
// Evaluates required fields, type correctness, value constraints, and shell injection safety.
func ValidateParameters(schema map[string]ParameterSpec, inputs map[string]any) error {
	if schema == nil {
		return nil
	}

	effectiveInputs := make(map[string]any)
	for k, v := range inputs {
		effectiveInputs[k] = v
	}

	// 1. Verify required fields and apply defaults
	for paramName, spec := range schema {
		val, exists := effectiveInputs[paramName]
		if !exists || val == nil {
			if spec.Default != nil {
				effectiveInputs[paramName] = spec.Default
				val = spec.Default
				exists = true
			} else if spec.Required {
				return fmt.Errorf("%w: '%s' is required", ErrMissingRequiredParam, paramName)
			} else {
				continue
			}
		}

		if err := validateSingleParameter(paramName, spec, val); err != nil {
			return err
		}
	}

	return nil
}

func validateSingleParameter(name string, spec ParameterSpec, val any) error {
	switch strings.ToLower(spec.Type) {
	case "string":
		strVal, ok := val.(string)
		if !ok {
			return fmt.Errorf("%w: parameter '%s' must be a string, got %T", ErrInvalidParameterType, name, val)
		}

		// Security: Prevent command injection via parameter substitution
		if err := CheckShellSafety(strVal); err != nil {
			return fmt.Errorf("%w: parameter '%s': %v", ErrCommandInjectionRisk, name, err)
		}

		if spec.Min != nil && float64(len(strVal)) < *spec.Min {
			return fmt.Errorf("%w: parameter '%s' length %d < min %v", ErrConstraintViolation, name, len(strVal), *spec.Min)
		}
		if spec.Max != nil && float64(len(strVal)) > *spec.Max {
			return fmt.Errorf("%w: parameter '%s' length %d > max %v", ErrConstraintViolation, name, len(strVal), *spec.Max)
		}
		if spec.Regex != "" {
			matched, err := regexp.MatchString(spec.Regex, strVal)
			if err != nil || !matched {
				return fmt.Errorf("%w: parameter '%s' does not match regex '%s'", ErrConstraintViolation, name, spec.Regex)
			}
		}

	case "integer":
		var numVal float64
		switch v := val.(type) {
		case int:
			numVal = float64(v)
		case int64:
			numVal = float64(v)
		case int32:
			numVal = float64(v)
		case float64:
			if v != float64(int64(v)) {
				return fmt.Errorf("%w: parameter '%s' must be an integer, got float with fraction %v", ErrInvalidParameterType, name, v)
			}
			numVal = v
		default:
			return fmt.Errorf("%w: parameter '%s' must be an integer, got %T", ErrInvalidParameterType, name, val)
		}

		if spec.Min != nil && numVal < *spec.Min {
			return fmt.Errorf("%w: parameter '%s' value %v < min %v", ErrConstraintViolation, name, numVal, *spec.Min)
		}
		if spec.Max != nil && numVal > *spec.Max {
			return fmt.Errorf("%w: parameter '%s' value %v > max %v", ErrConstraintViolation, name, numVal, *spec.Max)
		}

	case "boolean":
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("%w: parameter '%s' must be a boolean, got %T", ErrInvalidParameterType, name, val)
		}

	case "enum":
		strVal, ok := val.(string)
		if !ok {
			return fmt.Errorf("%w: parameter '%s' must be a string enum, got %T", ErrInvalidParameterType, name, val)
		}
		found := false
		for _, allowed := range spec.AllowedValues {
			if strVal == allowed {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: parameter '%s' value '%s' not in allowed values %v", ErrConstraintViolation, name, strVal, spec.AllowedValues)
		}

	case "cidr":
		strVal, ok := val.(string)
		if !ok {
			return fmt.Errorf("%w: parameter '%s' must be a string CIDR, got %T", ErrInvalidParameterType, name, val)
		}
		if err := CheckShellSafety(strVal); err != nil {
			return fmt.Errorf("%w: parameter '%s': %v", ErrCommandInjectionRisk, name, err)
		}
		if _, _, err := net.ParseCIDR(strVal); err != nil {
			return fmt.Errorf("%w: parameter '%s' is not a valid CIDR: %w", ErrConstraintViolation, name, err)
		}

	case "ip":
		strVal, ok := val.(string)
		if !ok {
			return fmt.Errorf("%w: parameter '%s' must be a string IP, got %T", ErrInvalidParameterType, name, val)
		}
		if err := CheckShellSafety(strVal); err != nil {
			return fmt.Errorf("%w: parameter '%s': %v", ErrCommandInjectionRisk, name, err)
		}
		if ip := net.ParseIP(strVal); ip == nil {
			return fmt.Errorf("%w: parameter '%s' is not a valid IP: '%s'", ErrConstraintViolation, name, strVal)
		}

	default:
		return fmt.Errorf("%w: unsupported type '%s' for parameter '%s'", ErrInvalidParameterType, spec.Type, name)
	}

	return nil
}
