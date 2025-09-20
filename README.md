# Buffer Overflow Static Code Analyzer

A static code analyzer written in C to detect potential buffer overflow vulnerabilities in C source code.

## Features

- **Unsafe Function Detection**: Identifies calls to dangerous functions like `strcpy`, `gets`, `sprintf`, `scanf`, etc.
- **Array Bounds Analysis**: Detects potential array access without bounds checking
- **Buffer Size Analysis**: Flags small buffer declarations that may be at risk
- **Severity Scoring**: Rates vulnerabilities from 1-5 based on risk level
- **Detailed Reporting**: Provides line numbers, descriptions, and code snippets for each vulnerability

## Detected Vulnerabilities

### High Severity (5/5)
- `strcpy()` - No bounds checking
- `strcat()` - No bounds checking  
- `sprintf()` - No bounds checking
- `vsprintf()` - No bounds checking
- `gets()` - Extremely unsafe, no bounds checking

### Medium-High Severity (4/5)
- `scanf()`, `fscanf()`, `sscanf()` - Potential buffer overflow
- `memcpy()`, `memmove()` - No bounds checking
- `bcopy()` - Deprecated unsafe function
- `getwd()` - Deprecated, use `getcwd()`

### Medium Severity (3/5)
- `strncpy()`, `strncat()` - May not null-terminate
- `realpath()` - Potentially unsafe without proper buffer size
- Array access with variable indices without bounds checking

### Low Severity (2/5)
- `bzero()` - Deprecated, use `memset()`
- Small buffer declarations (< 256 bytes)

## Building

```bash
make
```

Or compile manually:
```bash
gcc -Wall -Wextra -std=c99 -O2 -o buffer_analyzer buffer_analyzer.c
```

## Usage

```bash
./buffer_analyzer <file1.c> [file2.c] [file3.c] ...
```

### Example

```bash
./buffer_analyzer test_vulnerable.c test_safe.c
```

## Sample Output

```
Buffer Overflow Static Code Analyzer v1.0
==========================================

Analyzing file: test_vulnerable.c

=== BUFFER OVERFLOW VULNERABILITY REPORT ===
Total vulnerabilities found: 8

VULNERABILITY #1
File: test_vulnerable.c
Line: 8
Function: strcpy
Severity: 5/5
Description: Unsafe string copy - no bounds checking
Code:     strcpy(buffer, input);
----------------------------------------

VULNERABILITY #2
File: test_vulnerable.c
Line: 16
Function: gets
Severity: 5/5
Description: Extremely unsafe input function - no bounds checking
Code:     gets(buffer);
----------------------------------------

[... additional vulnerabilities ...]

SUMMARY BY SEVERITY:
Severity 5: 4 vulnerabilities
Severity 4: 2 vulnerabilities
Severity 3: 1 vulnerabilities
Severity 2: 1 vulnerabilities
```

## Test Files

- `test_vulnerable.c` - Contains various buffer overflow vulnerabilities for testing
- `test_safe.c` - Contains safe coding practices that should not trigger warnings

## Installation

```bash
make install
```

This will copy the analyzer to `/usr/local/bin/` for system-wide access.

## Limitations

- This is a basic static analyzer and may produce false positives
- Does not perform complex data flow analysis
- Cannot detect all possible buffer overflow scenarios
- Best used as part of a comprehensive security review process

## Safe Alternatives

The analyzer detects unsafe functions. Here are safe alternatives:

| Unsafe Function | Safe Alternative |
|----------------|------------------|
| `strcpy()` | `strncpy()` + null termination |
| `strcat()` | `strncat()` |
| `sprintf()` | `snprintf()` |
| `gets()` | `fgets()` |
| `scanf("%s")` | `scanf("%Ns")` (with field width) |

## Contributing

Feel free to extend the analyzer with additional detection rules or improve the existing ones.
