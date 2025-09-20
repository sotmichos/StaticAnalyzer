#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_LINE_LENGTH 1024
#define MAX_FUNCTION_NAME 64
#define MAX_VULNERABILITIES 1000

typedef struct {
    char function_name[MAX_FUNCTION_NAME];
    char description[256];
    int severity; // 1-5, 5 being most severe
} UnsafeFunction;

typedef struct {
    char filename[256];
    int line_number;
    char function_name[MAX_FUNCTION_NAME];
    char description[256];
    int severity;
    char code_snippet[MAX_LINE_LENGTH];
} Vulnerability;

UnsafeFunction unsafe_functions[] = {
    {"strcpy", "Unsafe string copy - no bounds checking", 5},
    {"strcat", "Unsafe string concatenation - no bounds checking", 5},
    {"sprintf", "Unsafe string formatting - no bounds checking", 5},
    {"vsprintf", "Unsafe string formatting - no bounds checking", 5},
    {"gets", "Extremely unsafe input function - no bounds checking", 5},
    {"scanf", "Unsafe input function - potential buffer overflow", 4},
    {"fscanf", "Unsafe input function - potential buffer overflow", 4},
    {"sscanf", "Unsafe input function - potential buffer overflow", 4},
    {"strncpy", "Potentially unsafe - may not null-terminate", 3},
    {"strncat", "Potentially unsafe - may not null-terminate", 3},
    {"memcpy", "Unsafe memory copy - no bounds checking", 4},
    {"memmove", "Unsafe memory move - no bounds checking", 4},
    {"bcopy", "Deprecated unsafe memory copy", 4},
    {"bzero", "Deprecated - use memset instead", 2},
    {"getwd", "Deprecated unsafe function - use getcwd", 4},
    {"realpath", "Potentially unsafe without proper buffer size", 3}
};

int num_unsafe_functions = sizeof(unsafe_functions) / sizeof(UnsafeFunction);
Vulnerability vulnerabilities[MAX_VULNERABILITIES];
int vulnerability_count = 0;

void trim_whitespace(char *str) {
    char *end;
    
    while(isspace((unsigned char)*str)) str++;
    
    if(*str == 0) return;
    
    end = str + strlen(str) - 1;
    while(end > str && isspace((unsigned char)*end)) end--;
    
    end[1] = '\0';
}

int is_unsafe_function(const char *line, UnsafeFunction **found_func) {
    for (int i = 0; i < num_unsafe_functions; i++) {
        char *pos = strstr(line, unsafe_functions[i].function_name);
        if (pos != NULL) {
            char *paren_pos = pos + strlen(unsafe_functions[i].function_name);
            while (*paren_pos == ' ' || *paren_pos == '\t') paren_pos++;
            
            if (*paren_pos == '(') {
                if (pos > line) {
                    char prev_char = *(pos - 1);
                    if (isalnum(prev_char) || prev_char == '_') {
                        continue; // Part of a larger identifier
                    }
                }
                *found_func = &unsafe_functions[i];
                return 1;
            }
        }
    }
    return 0;
}

void check_array_access(const char *line, const char *filename, int line_number) {
    char *bracket_pos = strchr(line, '[');
    if (bracket_pos == NULL) return;
    
    char *close_bracket = strchr(bracket_pos, ']');
    if (close_bracket == NULL) return;
    
    char index_str[256];
    int index_len = close_bracket - bracket_pos - 1;
    if (index_len > 0 && index_len < 255) {
        strncpy(index_str, bracket_pos + 1, index_len);
        index_str[index_len] = '\0';
        trim_whitespace(index_str);
        
        if (!isdigit(index_str[0]) && strlen(index_str) > 0) {
            if (vulnerability_count < MAX_VULNERABILITIES) {
                strcpy(vulnerabilities[vulnerability_count].filename, filename);
                vulnerabilities[vulnerability_count].line_number = line_number;
                strcpy(vulnerabilities[vulnerability_count].function_name, "array_access");
                snprintf(vulnerabilities[vulnerability_count].description, 
                        sizeof(vulnerabilities[vulnerability_count].description) - 1,
                        "Potential buffer overflow: Array access with variable index '%s' without bounds checking", 
                        index_str);
                vulnerabilities[vulnerability_count].severity = 3;
                strncpy(vulnerabilities[vulnerability_count].code_snippet, line, MAX_LINE_LENGTH - 1);
                vulnerabilities[vulnerability_count].code_snippet[MAX_LINE_LENGTH - 1] = '\0';
                vulnerability_count++;
            }
        }
    }
}

void check_buffer_declaration(const char *line, const char *filename, int line_number) {
    if (strstr(line, "char") && strstr(line, "[")) {
        char *bracket_start = strchr(line, '[');
        char *bracket_end = strchr(bracket_start, ']');
        
        if (bracket_start && bracket_end) {
            char size_str[32];
            int size_len = bracket_end - bracket_start - 1;
            if (size_len > 0 && size_len < 31) {
                strncpy(size_str, bracket_start + 1, size_len);
                size_str[size_len] = '\0';
                trim_whitespace(size_str);
                
                int buffer_size = atoi(size_str);
                if (buffer_size > 0 && buffer_size < 256) {
                    if (vulnerability_count < MAX_VULNERABILITIES) {
                        strcpy(vulnerabilities[vulnerability_count].filename, filename);
                        vulnerabilities[vulnerability_count].line_number = line_number;
                        strcpy(vulnerabilities[vulnerability_count].function_name, "small_buffer");
                        snprintf(vulnerabilities[vulnerability_count].description, 
                                sizeof(vulnerabilities[vulnerability_count].description) - 1,
                                "Small buffer declaration (%d bytes) - potential overflow risk", 
                                buffer_size);
                        vulnerabilities[vulnerability_count].severity = 2;
                        strncpy(vulnerabilities[vulnerability_count].code_snippet, line, MAX_LINE_LENGTH - 1);
                        vulnerabilities[vulnerability_count].code_snippet[MAX_LINE_LENGTH - 1] = '\0';
                        vulnerability_count++;
                    }
                }
            }
        }
    }
}

void analyze_line(const char *line, const char *filename, int line_number) {
    UnsafeFunction *unsafe_func = NULL;
    
    char *trimmed = (char*)line;
    while (isspace(*trimmed)) trimmed++;
    
    if (strncmp(trimmed, "//", 2) == 0) return;
    
    if (strncmp(trimmed, "/*", 2) == 0) return;
    
    char *end = trimmed + strlen(trimmed) - 1;
    while (end > trimmed && isspace(*end)) end--;
    if (*end == '{') return;
    
    if (is_unsafe_function(line, &unsafe_func)) {
        if (vulnerability_count < MAX_VULNERABILITIES) {
            strcpy(vulnerabilities[vulnerability_count].filename, filename);
            vulnerabilities[vulnerability_count].line_number = line_number;
            strcpy(vulnerabilities[vulnerability_count].function_name, unsafe_func->function_name);
            strcpy(vulnerabilities[vulnerability_count].description, unsafe_func->description);
            vulnerabilities[vulnerability_count].severity = unsafe_func->severity;
            strncpy(vulnerabilities[vulnerability_count].code_snippet, line, MAX_LINE_LENGTH - 1);
            vulnerabilities[vulnerability_count].code_snippet[MAX_LINE_LENGTH - 1] = '\0';
            vulnerability_count++;
        }
    }
    
    check_array_access(line, filename, line_number);
    
    check_buffer_declaration(line, filename, line_number);
}

void analyze_file(const char *filename) {
    FILE *file = fopen(filename, "r");
    if (file == NULL) {
        printf("Error: Cannot open file %s\n", filename);
        return;
    }
    
    char line[MAX_LINE_LENGTH];
    int line_number = 1;
    
    printf("Analyzing file: %s\n", filename);
    
    while (fgets(line, sizeof(line), file)) {
        line[strcspn(line, "\n")] = 0;
        
        char *trimmed = line;
        while (isspace(*trimmed)) trimmed++;
        
        if (strlen(trimmed) > 0 && trimmed[0] != '/' && !(trimmed[0] == '/' && trimmed[1] == '/')) {
            analyze_line(line, filename, line_number);
        }
        
        line_number++;
    }
    
    fclose(file);
}

void print_vulnerability_report() {
    printf("\n=== BUFFER OVERFLOW VULNERABILITY REPORT ===\n");
    printf("Total vulnerabilities found: %d\n\n", vulnerability_count);
    
    if (vulnerability_count == 0) {
        printf("No buffer overflow vulnerabilities detected.\n");
        return;
    }
    
    for (int i = 0; i < vulnerability_count - 1; i++) {
        for (int j = 0; j < vulnerability_count - i - 1; j++) {
            if (vulnerabilities[j].severity < vulnerabilities[j + 1].severity) {
                Vulnerability temp = vulnerabilities[j];
                vulnerabilities[j] = vulnerabilities[j + 1];
                vulnerabilities[j + 1] = temp;
            }
        }
    }
    
    for (int i = 0; i < vulnerability_count; i++) {
        printf("VULNERABILITY #%d\n", i + 1);
        printf("File: %s\n", vulnerabilities[i].filename);
        printf("Line: %d\n", vulnerabilities[i].line_number);
        printf("Function: %s\n", vulnerabilities[i].function_name);
        printf("Severity: %d/5\n", vulnerabilities[i].severity);
        printf("Description: %s\n", vulnerabilities[i].description);
        printf("Code: %s\n", vulnerabilities[i].code_snippet);
        printf("----------------------------------------\n");
    }
    
    int severity_counts[6] = {0}; // Index 0 unused, 1-5 for severity levels
    for (int i = 0; i < vulnerability_count; i++) {
        severity_counts[vulnerabilities[i].severity]++;
    }
    
    printf("\nSUMMARY BY SEVERITY:\n");
    for (int i = 5; i >= 1; i--) {
        if (severity_counts[i] > 0) {
            printf("Severity %d: %d vulnerabilities\n", i, severity_counts[i]);
        }
    }
}

void print_usage(const char *program_name) {
    printf("Buffer Overflow Static Code Analyzer\n");
    printf("Usage: %s <file1.c> [file2.c] [file3.c] ...\n", program_name);
    printf("\nThis analyzer detects potential buffer overflow vulnerabilities in C code including:\n");
    printf("- Unsafe function calls (strcpy, gets, sprintf, etc.)\n");
    printf("- Array access without bounds checking\n");
    printf("- Small buffer declarations\n");
    printf("\nExample: %s vulnerable_code.c secure_code.c\n", program_name);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    printf("Buffer Overflow Static Code Analyzer v1.0\n");
    printf("==========================================\n\n");
    
    for (int i = 1; i < argc; i++) {
        analyze_file(argv[i]);
    }
    
    print_vulnerability_report();
    
    return 0;
}
