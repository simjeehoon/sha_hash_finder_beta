#include <stdio.h>

/*help message를 출력*/
void print_help(){
	puts("Usage:");
	puts("  > fmd5/fsha1 [FILE_EXTENSION] [MINSIZE] [MAXSIZE] [TARGET_DIRECTORY]");
	puts("     >> [SET_INDEX] [OPTION ... ]");
	puts("        [OPTION ... ]");
	puts("        d [LIST_IDX] : delete [LIST_IDX] file");
	puts("        i : ask for confirmation before delete");
	puts("        f : force delete except the recently modified file");
	puts("        t : force move to Trash except the recently modified file");
	puts("  > help");
	puts("  > exit\n");
}

/*help 내장명령어를 실행시킴*/
int main(void){
	print_help();
}
