CXX ?= c++
CXXFLAGS ?= -std=c++20 -Wall -Wextra -Werror -Iinclude -Itests
# Tests run under the sanitizers: a bounds-checking library that is only
# checked by its own assertions has proved nothing.
SAN ?= -fsanitize=address,undefined -fno-omit-frame-pointer -g

.PHONY: test demo clean

test:
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $(SAN) tests/test_bytespan.cpp -o build/tests
	$(CXX) $(CXXFLAGS) $(SAN) tests/test_edges.cpp -o build/edges
	$(CXX) $(CXXFLAGS) $(SAN) tests/test_signed.cpp -o build/signed
	$(CXX) $(CXXFLAGS) $(SAN) tests/test_float.cpp -o build/float
	$(CXX) $(CXXFLAGS) $(SAN) tests/test_numeric.cpp -o build/numeric
	./build/tests
	./build/edges
	./build/signed
	./build/float
	./build/numeric

demo:
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -O2 example/main.cpp -o build/demo
	./build/demo

clean:
	rm -rf build
