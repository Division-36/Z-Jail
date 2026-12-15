#include <iostream>
static int get_val(){
	static int x = 42; /* function-local static: exercises __cxa_guard/futex */
	return x;
}
int main(){
	std::cout << "cpp=" << get_val() << "\n";
	return 0;
}
