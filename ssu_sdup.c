#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <errno.h>

//fork 후 exec을 하는 함수.
int forkexec(const char* path, char **argv){
	pid_t pid = fork();
	if(pid < 0){
		fprintf(stderr, "fork error!\n");
		return -1;
	}
	else if(pid == 0){
		//자식 process에서 execv 호출
		int value = execv(path, argv);
		if(value < 0){//execv 실패의 경우
			fprintf(stderr, "Error! %s\n", strerror(errno));
			exit(-1);
		}
	} else {
		//자식 프로세스의 종료를 기다림.
		pid_t childid = wait(NULL);
		if(childid == pid)
			return 0;
		else return -1;
	}
	return -1;
}

/*프롬프트를 실행하는 함수
 * 입력된 명령어에 따라 새로운 자식 프로세스를 실행시킨다.*/
void main_prompt(){
	int i; //띄어쓰기 단위 argument를 셀 변수
	bool wrong=false; //잘못된 입력을 받았을 경우 상태를 저장하는 변수
	char userInput[8196]; //표준 입력이 저장될 char배열
	char *tok;
	char *splited_str[6];
	while(1){
		i = 0;
		wrong=false;
		//변수 초기화

		printf("WhiteChair> "); // 콘솔 출력
		fgets(userInput, sizeof(userInput), stdin); // 입력 받기
		
		//스페이스, 개행 단위로 문자열을 나눔.
		tok = strtok(userInput, " \n");
		while(tok != NULL){
			if(i >= 5){
				//최대 5개의 인자를 받을 수 있음.
				printf("too many arguments.\n");
				wrong = true;
				break;
			}
			splited_str[i++] = tok;
			tok = strtok(NULL, " \n");
		}
		//execv 파라미터 처리
		splited_str[i] = NULL;
		if(wrong || i == 0){
			//잘못되거나 입력이 없으면 반복문 재실행
			continue;
		}
		else if(strcmp(splited_str[0], "fmd5") == 0){
			forkexec("./fmd5", splited_str);
		}
		else if(strcmp(splited_str[0], "fsha1") == 0){
			forkexec("./fsha1", splited_str);
		}
		else if(strcmp(splited_str[0], "exit") == 0){
			//exit 입력시 프롬프트 종료
			printf("Prompt End\n");
			exit(0);
		}
		else if(strcmp(splited_str[0], "help") == 0){
			//help 실행
			forkexec("./help", splited_str);
		}
		else{
			forkexec("./help", splited_str);
		}
	}
}

int main(){
	main_prompt();
}
