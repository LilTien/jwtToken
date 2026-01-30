CXX = g++
CXXFLAGS = -Wall -Wextra -std=c++17 -Iinclude
LIBS = -lssl -lcrypto -lpthread

#DIRECTORIES
SRC_DIR = src
INC_DIR = include
BIN_DIR = bin

# Files
SOURCES = $(SRC_DIR)/main.cpp $(SRC_DIR)/JWTHandler.cpp
TARGET = $(BIN_DIR)/my_app

# Default rule: Create bin directory and compile
all: $(TARGET)

$(TARGET): $(SOURCES)
	@mkdir -p $(BIN_DIR)
	$(CXX) $(CXXFLAGS) $(SOURCES) -o $(TARGET) $(LIBS)

# Clean rule: Remove compiled files
clean:
	rm -rf $(BIN_DIR)

# Run rule: Set env and execute
run: all
	JWT_SECRET="hello123" ./$(TARGET)