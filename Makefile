CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -O2
TARGET = buffer_analyzer
SOURCE = buffer_analyzer.c

all: $(TARGET)

$(TARGET): $(SOURCE)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCE)

clean:
	rm -f $(TARGET)

install: $(TARGET)
	cp $(TARGET) /usr/local/bin/

test: $(TARGET)
	./$(TARGET) test_vulnerable.c test_safe.c

.PHONY: all clean install test
