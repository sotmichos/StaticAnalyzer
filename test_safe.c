#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void safe_string_copy() {
    char buffer[100];
    char input[50] = "This is a safe string";
    
    strncpy(buffer, input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0'; // Ensure null termination
    printf("Buffer: %s\n", buffer);
}

void safe_input() {
    char buffer[50];
    
    printf("Enter some text: ");
    if (fgets(buffer, sizeof(buffer), stdin) != NULL) {
        buffer[strcspn(buffer, "\n")] = '\0';
        printf("You entered: %s\n", buffer);
    }
}

void safe_formatting() {
    char buffer[100];
    char name[50] = "John Doe";
    
    snprintf(buffer, sizeof(buffer), "Hello %s!", name);
    printf("Message: %s\n", buffer);
}

void safe_array_access() {
    char data[10];
    int index;
    
    printf("Enter index: ");
    scanf("%d", &index);
    
    if (index >= 0 && index < sizeof(data)) {
        data[index] = 'X';
        printf("Set data[%d] = X\n", index);
    } else {
        printf("Index %d is out of bounds!\n", index);
    }
}

void safe_concatenation() {
    char dest[50] = "Hello ";
    char src[20] = "World!";
    
    strncat(dest, src, sizeof(dest) - strlen(dest) - 1);
    printf("Result: %s\n", dest);
}

void safe_input_with_limit() {
    char username[20];
    
    printf("Enter username: ");
    scanf("%19s", username); // Leave space for null terminator
    printf("Username: %s\n", username);
}

void proper_buffer_size() {
    char buffer[256];
    char input[] = "This fits safely";
    
    strncpy(buffer, input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0';
}

int main() {
    printf("This file contains safe coding practices to avoid buffer overflows\n");
    
    safe_string_copy();
    safe_formatting();
    safe_concatenation();
    proper_buffer_size();
    
    printf("All operations completed safely!\n");
    
    return 0;
}
