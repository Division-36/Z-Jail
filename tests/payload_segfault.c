int main(void){
	*(volatile char *)0 = 1;
	return 0;
}
