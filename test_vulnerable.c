#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void vulnerable_strcpy() {
    char buffer[10];
    char input[100] = "This is a very long string that will overflow the buffer";
    
    strcpy(buffer, input);
    printf("Buffer: %s\n", buffer);
}

void vulnerable_gets() {
    char buffer[50];
    
    printf("Enter some text: ");
    gets(buffer);
    printf("You entered: %s\n", buffer);
}

void vulnerable_sprintf() {
    char buffer[20];
    char name[100] = "This is a very long name that will cause overflow";
    
    sprintf(buffer, "Hello %s!", name);
    printf("Message: %s\n", buffer);
}

void vulnerable_array_access() {
    char data[10];
    int index;
    
    printf("Enter index: ");
    scanf("%d", &index);
    
    data[index] = 'X';
    printf("Set data[%d] = X\n", index);
}

void vulnerable_strcat() {
    char dest[15] = "Hello ";
    char src[20] = "World! This is too long";
    
    strcat(dest, src);
    printf("Result: %s\n", dest);
}

void vulnerable_scanf() {
    char username[8];
    
    printf("Enter username: ");
    scanf("%s", username);
    printf("Username: %s\n", username);
}

void small_buffer_risk() {
    char tiny_buffer[4];
    char input[] = "overflow";
    
    strcpy(tiny_buffer, input);
}

int main() {
    printf("This file contains various buffer overflow vulnerabilities for testing\n");
    
    
    return 0;
}
