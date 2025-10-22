#include "path_queue.h"

#define SHA_BUFSIZE 1024*16
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <time.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/time.h>
#include <errno.h>
#include <ctype.h>
#include <stdbool.h>

/*휴지통 경로*/
#define TRASH_BIN_PATH "./.trash_bin"
#define HASH_SIZE SHA_DIGEST_LENGTH

char trash_bin_path[4097]; //휴지통 경로가 저장될 변수

/*extension, file size에 대한 정보가 저장된 구조체*/
struct checker_data{
	char *extension;
	long long minsize;
	long long maxsize;
};

//개별 파일의 경로, 수정시간, 접근시간을 담는 구조체
struct _each_file{
	char *path;
	time_t mtime;
	time_t atime;
};

// _each_file을 담는 양방향 링크드 리스트 노드
struct e_node{
	struct _each_file *data;
	struct e_node *prev, *next;
};

// _each_file에 대한 정보의 링크드리스트, 해쉬값, 파일 크기를 담는 구조체
struct _identical_list{
	long long file_size;
	unsigned char *hash;
	int file_count;
	struct e_node *head, *tail;
};

//_identical_list를 담는 양방향 링크드 리스트 노드
struct fs_node{
	struct _identical_list *data;
	struct fs_node *prev, *next;
};

//_identical_list의 링크드리스트 구조체
typedef struct _dup_list{
	int node_cnt;
	struct fs_node *head, *tail;
} DupList;


//file_size가 DupList에 있는지 확인하는 함수
//있을 경우 hint_pos에는 그 위치가 저장되며 true를 리턴한다.
//없을 경우에는 file_size보다 큰 size가 처음으로 등장한 노드가 저장되고 false를 리턴한다.
bool find_size(DupList *dupList, struct fs_node **hint_pos, long long file_size);

//identical list에 해쉬를 설정하는 함수
void set_hash(struct _identical_list *dst, unsigned char *hash);

//size가 DupList에 있을 때 hint_pos부터 해쉬를 비교해가며 알맞은 위치에 파일 정보를 넣는 함수
//신규 파일에 대한 해쉬가 생성되며, 신규 파일과 동일한 파일 크기를 가진 파일들에 대해
//해쉬가 갱신되지 않았다면 해쉬를 설정한다.
//해쉬가 리스트의 파일들과 일치하지 않으면 2 이상의 값 리턴.
//해쉬가 없으면 새로 노드를 생성하고 1 리턴.
//파일 사이즈가 0인 경우 해쉬를 계산하지 않음.
int dup_insert(DupList *dupList, struct fs_node *hint_pos, const char *full_path, struct stat64 *st);

//size가 DupList에 없을 때 새로 파일 정보를 삽입하는 함수
//해쉬를 구하지 않고 삽입한다.
//정상적이라면 1 리턴.
int new_insert(struct fs_node *hint_pos, const char *full_path, struct stat64 *st);

/*identical list의 맨 뒤에  file_data를 삽입하는 함수*/
int insert_to_identical_list(struct _identical_list *list, const char *full_path, struct stat64 *st);

//identical list를 생성하는 함수
struct _identical_list *make_identical_list(long long file_size, unsigned char* hash);

//identical list에 해쉬를 설정하는 함수
void set_hash(struct _identical_list *dst, unsigned char *hash);


/* enode를 만드는 함수.
 * 파라미터 data는 동적 할당된 메모리여야함.
 */
struct e_node *make_enode(struct _each_file *data, 
		struct e_node *prev, struct e_node *next);

/* enode를 제거하는 함수.
 * data가 동적할당되었으면 동적 해제하고 노드 삭제.
 */
struct e_node *delete_enode(struct e_node *node);

/* fsnode를 만드는 함수.
 * 파라미터 data는 동적 할당된 메모리여야함.
 */
struct fs_node *make_fsnode(struct _identical_list *data, 
		struct fs_node *prev, struct fs_node *next);

/* fsnode를 제거하는 함수.
 * data가 동적할당되었으면 동적 해제하고 노드 삭제.
 */
struct fs_node *delete_fsnode(struct fs_node *node);

//해쉬값이 유일한 파일들 삭제
int remove_single_file(DupList *dupList);

/* dst 배열의 사이즈는 SHA_DIGEST_LENGTH여야 합니다. */
int get_hash(const char *path, unsigned char *dst){
    int bytes;
    unsigned char data[SHA_BUFSIZE] = {0};
    SHA_CTX shaContext;
    SHA1_Init(&shaContext);
	int fd = open(path, O_RDONLY | O_LARGEFILE);
	if(fd < 0){
		printf("open failed.");
		return -1;
	}
    while (1){
		bytes = read(fd, data, sizeof(data));
		if(bytes < 0){
			printf("ERROR while hashing(sha1)\n");
			return -1;
		}
		else if(bytes == 0){
			break;
		}else{
			SHA1_Update(&shaContext, data, bytes);
		}
	}
    SHA1_Final(dst,&shaContext);
	close(fd);
    return 0;
}

//time_t를 포맷에 맞게 출력하는 함수
void time_print(time_t src_time){
	struct tm* timeinfo = localtime(&src_time);
	printf("%04d-%02d-%02d %02d:%02d:%02d",
			timeinfo->tm_year+1900, timeinfo->tm_mon+1, timeinfo->tm_mday,
			timeinfo->tm_hour, timeinfo->tm_min, timeinfo->tm_sec);
}

//hash1과 hash2를 비교
//같은 hash이면 true, 아니면 false 리턴
bool samehash(const unsigned char* hash1, const unsigned char* hash2){
	for(size_t i = 0 ; i < HASH_SIZE; i++)
		if(hash1[i] != hash2[i])
			return false;
	return true;
}

//DupList 생성 함수
void init_dup_list(DupList *dupList){
	dupList->node_cnt = 0; //노드 개수 초기화
	/*더미 노드 생성*/
	dupList->head = make_fsnode(NULL, NULL, NULL);
	dupList->tail = make_fsnode(NULL, NULL, NULL);
	dupList->head->next = dupList->tail;
	dupList->head->prev = dupList->head;
	dupList->tail->next = dupList->tail;
	dupList->tail->prev = dupList->head;
}

//DupList 동적 해제 함수
void free_dup_list(DupList *dupList){
	struct fs_node *node = dupList->head->next;
	while(node != dupList->tail){
		node = delete_fsnode(node);
	}
	free(dupList->head);
	free(dupList->tail);
}

//hash를 화면에 출력 
void hash_print(const unsigned char *hash){
	for(size_t i = 0 ; i< HASH_SIZE ; i++){
		printf("%02x", hash[i]);
	}
}

//long long 타입의 num을 3자리마다 ','를 삽입하여 출력
void print_lld_with_comma(long long num){
	char buf[120] = {0};
	sprintf(buf, "%lld", num);
	int j, len;
	j = len = strlen(buf);
	for(int i = 0 ; i < len ; i++){
		putchar(buf[i]);
		if(--j % 3 == 0 && j > 0)//comma 삽입
			putchar(',');
	}
}

//DupList를 화면에 출력
void print_dup_list(DupList *dupList){
	struct fs_node *cur = dupList->head->next;
	struct e_node *filenode = NULL;
	for(int i = 0 ; i < dupList->node_cnt ; i++){
		printf("---- identical files #%d (", i+1);
		print_lld_with_comma(cur->data->file_size);
		printf(" bytes");
		if(cur->data->file_size != 0){//file_size가 0이 아닐때만 hash 출력
			printf(" - ");
			hash_print(cur->data->hash);
		}
		printf(") ----\n");
		filenode = cur->data->head->next; //처음 노드 할당
		for(int j = 0 ; j < cur->data->file_count ; j++){
			printf("[%d] %s (mtime : ", j+1, filenode->data->path);
			time_print(filenode->data->mtime);	//mtime 출력
			printf(") (atime : ");
			time_print(filenode->data->atime);  //atime 출력
			printf(")\n");
			filenode = filenode->next;
		}
		putchar('\n');
		cur = cur->next;
	}
}


//DupList에 파일정보 삽입
int insert_to_duplist(DupList *dupList, const char *full_path, struct stat64 *st){
	struct fs_node *hint_pos;
	/*리스트에서 사이즈 검색*/
	if(find_size(dupList, &hint_pos, st->st_size)){ //사이즈 발견
		//hint_pos부터 해쉬를 비교해가며 적절한 위치에 삽입
		if(dup_insert(dupList, hint_pos, full_path, st) == 1)
			dupList->node_cnt++; //해쉬가 없었을 경우 노드 카운트 증가
	}
	else{ //사이즈가 없는 경우
		/*해쉬를 구하지 않고 hint_pos prev 위치에 삽입*/
		new_insert(hint_pos, full_path, st);
		dupList->node_cnt++;
	}
	return 0;
}

//file_size가 DupList에 있는지 확인하는 함수
//있을 경우 hint_pos에는 그 위치가 저장되며 true를 리턴한다.
//없을 경우에는 file_size보다 큰 size가 처음으로 등장한 노드가 저장되고 false를 리턴한다.
bool find_size(DupList *dupList, struct fs_node **hint_pos, long long file_size){
	struct fs_node *node = dupList->head->next;
	bool found = false;
	while(node != dupList->tail){
		if(node->data->file_size == file_size){
			found = true;
			break;
		}
		else if(node->data->file_size > file_size)
			break;
		else
			node = node->next;
	}
	*hint_pos = node;
	return found;
}


//size가 DupList에 있을 때 hint_pos부터 해쉬를 비교해가며 알맞은 위치에 파일 정보를 넣는 함수
//신규 파일에 대한 해쉬가 생성되며, 신규 파일과 동일한 파일 크기를 가진 파일들에 대해
//해쉬가 갱신되지 않았다면 해쉬를 설정한다.
//해쉬가 발견되면 해당 리스트에 노드를 삽입하고  2 이상의 값 리턴.
//해쉬가 없으면 새로 노드를 생성하고 1 리턴.
//파일 사이즈가 0인 경우 해쉬를 계산하지 않음.
int dup_insert(DupList *dupList, struct fs_node *hint_pos, const char *full_path, struct stat64 *st){
	unsigned char unique_hash[HASH_SIZE] = {0};
	unsigned char new_hash[HASH_SIZE] = {0};

	long long file_size = hint_pos->data->file_size;
	struct fs_node *node = hint_pos;
	/* 새 파일의 해쉬를 구한다.*/
	if(file_size != 0 && get_hash(strrchr(full_path, '/') + 1, new_hash) != 0){
		return -1;
	}
	while(node != dupList->tail && node->data->file_size == file_size){ 
		//node가 끝이 아니고, 파일 사이즈가 같을때까지
		if(file_size != 0 && node->data->hash == NULL){
			//단일 파일에 대한 해쉬 갱신
			const char *need_hash_path = node->data->head->next->data->path;
				/*해쉬를 얻어서 새로 설정*/
			if(get_hash(need_hash_path, unique_hash) != 0){
				node = node->next; //다음 노드 탐색
				continue;
			}
			set_hash(node->data, unique_hash);
			//해쉬 갱신 완료
		}
		//해쉬가 존재하는 노드를 발견했다면
		if(file_size == 0 || samehash(node->data->hash, new_hash)){
			return insert_to_identical_list(node->data, full_path, st); //해당 identical list에 파일 정보를 삽입
		}
		else
			node = node->next; //다음 노드 탐색
	}
	/*해쉬가 리스트에 없는 경우*/

	struct fs_node *newnode = make_fsnode( //새 노드 생성
			make_identical_list(file_size, new_hash), //노드 내 data 생성
			node->prev, node);
	node->prev->next = newnode;
	node->prev = newnode;
	return insert_to_identical_list(newnode->data, full_path, st); //1 리턴
}

//size가 DupList에 없을 때 새로 파일 정보를 삽입하는 함수
//해쉬를 구하지 않고 삽입한다.
//정상적이라면 1 리턴.
int new_insert(struct fs_node *hint_pos, const char *full_path, struct stat64 *st){
	struct fs_node *newnode = make_fsnode( //새 노드 생성
			make_identical_list(st->st_size, NULL), // 해쉬 정보는 NULL로 한다. 
			hint_pos->prev, hint_pos);
	hint_pos->prev->next = newnode;
	hint_pos->prev = newnode;
	return insert_to_identical_list(newnode->data, full_path, st); //1 리턴
}

/*identical list의 맨 뒤에  file_data를 삽입하는 함수*/
int insert_to_identical_list(struct _identical_list *list, const char *full_path, struct stat64 *st){
	/*node 동적 할당*/
	struct _each_file *node_data = (struct _each_file *)malloc(sizeof(struct _each_file));
	/*nodedata 초기화*/
	node_data->atime = st->st_atime;
	node_data->mtime = st->st_mtime;
	node_data->path = (char *)malloc(strlen(full_path)+1);
	strcpy(node_data->path, full_path);

	struct e_node *pos = list->tail;
	
	/*맨 뒤에 삽입*/
	struct e_node *new_node = make_enode(node_data, pos->prev, pos);
	pos->prev->next = new_node;
	pos->prev = new_node;
	return ++(list->file_count);
}

//identical list를 생성하는 함수
struct _identical_list *make_identical_list(long long file_size, unsigned char* hash){
	/*identical_list를 위한 동적할당*/
	struct _identical_list *identical_list =
		(struct _identical_list *)malloc(sizeof(struct _identical_list));
	/*identical_list 초기화*/
	identical_list->file_size = file_size; //file_size 배정 
	if(hash == NULL){ //사이즈가 유일한 파일이면 해쉬 복사할 필요가 없음.
		identical_list->hash = NULL;
	}
	else{ //해쉬 복사
		identical_list->hash = (unsigned char*)malloc(HASH_SIZE);
		memcpy(identical_list->hash, hash, HASH_SIZE);
	}
	/*링크드 리스트 초기화*/
	identical_list->file_count = 0;
	identical_list->head = make_enode(NULL, NULL, NULL);
	identical_list->tail = make_enode(NULL, NULL, NULL);
	identical_list->head->prev = identical_list->head;
	identical_list->head->next = identical_list->tail;
	identical_list->tail->prev = identical_list->head;
	identical_list->tail->next = identical_list->tail;
	return identical_list;
}

//identical list에 해쉬를 설정하는 함수
void set_hash(struct _identical_list *dst, unsigned char *hash){
	if(dst->hash != NULL)
		free(dst->hash);
	dst->hash = (unsigned char*)malloc(HASH_SIZE);
	memcpy(dst->hash, hash, HASH_SIZE);
}

//identical list를 동적 해제하는 함수
void delete_identical_list(struct _identical_list *list){
	if(list->hash != NULL){
		free(list->hash); //hash 배열 초기화
	}
	struct e_node *delnode = list->head->next, *tmp = NULL;
	/*더미 노드를 제외한 e_node 삭제*/
	while(delnode != list->tail){
		tmp = delnode->next;
		delete_enode(delnode);
		delnode = tmp;
	}
	/*더미 노드 삭제*/
	free(list->head);
	free(list->tail);
}

/* enode를 만드는 함수.
 * 파라미터 data는 동적 할당된 메모리여야함.
 */
struct e_node *make_enode(struct _each_file *data, 
		struct e_node *prev, struct e_node *next){
	/*e_node를 위한 동적할당*/
	struct e_node *node =
		(struct e_node *)malloc(sizeof(struct e_node));
	/*e_node 초기화*/
	node->prev = prev;
	node->next = next;
	node->data = data; 
	return node;
}

/* enode를 제거하는 함수.
 * data가 동적할당되었으면 동적 해제하고 노드 삭제.
 */
struct e_node *delete_enode(struct e_node *node){
	struct e_node *tmp = node->next;
	node->prev->next = node->next;
	node->next->prev = node->prev;
	if(node->data != NULL){
		if(node->data->path != NULL)
			free(node->data->path);
		free(node->data);
	}
	free(node);
	return tmp;
}

/* fsnode를 만드는 함수.
 * 파라미터 data는 동적 할당된 메모리여야함.
 */
struct fs_node *make_fsnode(struct _identical_list *data, 
		struct fs_node *prev, struct fs_node *next){
	/*fs_node를 위한 동적할당*/
	struct fs_node *node = (struct fs_node *)malloc(sizeof(struct fs_node));
	/*fs_node 초기화*/
	node->prev = prev;
	node->next = next;
	node->data = data; 
	return node;
}

/* fsnode를 제거하는 함수.
 * data가 동적할당되었으면 동적 해제하고 노드 삭제.
 */
struct fs_node *delete_fsnode(struct fs_node *node){
	struct fs_node *tmp = node->next;
	node->prev->next = node->next;
	node->next->prev = node->prev;
	if(node->data != NULL)
		delete_identical_list(node->data);
	free(node);
	return tmp;
}

//해쉬값이 유일한 파일들 삭제
int remove_single_file(DupList *dupList){
	struct fs_node *node = dupList->head->next;
	while(node != dupList->tail){
		if(node->data->file_count <= 1){
			node = delete_fsnode(node);
			dupList->node_cnt--;
		}
		else
			node = node->next;
	}
	return dupList->node_cnt;
}

//index번째 fs_node를 구하는 함수
struct fs_node *get_fsnode_with_index(DupList *dupList, int index){
	struct fs_node *target = dupList->head;
	for(int i = 0 ; i < index ; i++){
		target = target->next;
	}
	if(target == dupList->head || target == dupList->tail)
		return NULL;
	else
		return target;
}

//file_size를 조건에 맞는지 검사하는 함수
bool size_in_range(const struct checker_data* checker_data, long long filesize){
	/*filesize가 범위내에 있는지 검사*/
	if(checker_data->minsize == (long long)-1 && 
			checker_data->maxsize == (long long)-1)//All files
		return true;
	else if(checker_data->minsize == (long long)-1){//min size 제한이 없을때
		return filesize <= checker_data->maxsize;
	}
	else if(checker_data->maxsize == (long long)-1){//max size 제한이 없을때
		return filesize >= checker_data->minsize;
	}
	else{
		return (filesize >= checker_data->minsize && filesize <= checker_data->maxsize);
	}
}

//checker_data를 이용해 파일 name과 file_size가 조건에 맞는지 검사
bool check_file(const struct checker_data* checker_data, const char* name, long long filesize){
	//file size 검사
	if(!size_in_range(checker_data, filesize)){
		return false;
	}
	/* 모든 파일 허용 */
	else if(checker_data->extension == NULL)
		return true;
	else{
		/* 확장자 ptr+1를 checker_data의 확장자와 비교*/
		const char* ptr = strrchr(name, '.');
		if(ptr == NULL)
			return false;
		else if(strcmp(ptr+1, checker_data->extension) == 0) //확장자 일치
			return true;
		else
			return false;
	}
}

//디렉토리 경로와 파일 이름을 조합한 뒤 dst에 저장.
char* join_path(const char *dir_path, const char *file_name, char *dst){
	strcpy(dst, "");
	strcat(dst, dir_path);
	if(dst[strlen(dst) - 1] != '/')
		strcat(dst, "/");
	strcat(dst, file_name);
	return dst;
}

//scandir filter
static int scan_filter(const struct dirent *dirent){
	if(strcmp(dirent->d_name, ".") == 0 || strcmp(dirent->d_name, "..") == 0){
		//., .. 디렉토리는 pass
		return 0;
	}
	else if(dirent->d_type != DT_DIR && dirent->d_type != DT_REG){
		//정규 파일/디렉토리 파일이 아니면 pass
		return 0;
	}
	else
		return 1;
}

/*탐색 금지 디렉토리인지 검사하는 함수*/
bool is_inaccessible_dir(const char *full_dir_path){
	const char *inaccessible[]={
		"/proc",
		"/run",
		"/sys",
		trash_bin_path
	};
	/*탐색 금지 디렉토리로 시작하는 path이면 true 리턴*/
	for(size_t i = 0 ; i < sizeof(inaccessible)/sizeof(char*) ; i++){
		if(strncmp(full_dir_path, inaccessible[i], strlen(inaccessible[i])) == 0){
			return true;
		}
	}
	return false;
}

void search(DupList *dupList, const struct checker_data *checker_data, const char *root_path){
	PathQueue *path_queue = make_path_queue(); //path 큐 생성
	enqueue(path_queue, root_path); //큐에 root_path 삽입
	char cwd[4097];
	getcwd(cwd,sizeof(cwd)); //현재 작업 디렉토리를 cwd에 임시 저장

	char q_path[4097]; //BFS에 의해 선택된 디렉토리의 경로
	char file_real_path[4097]; //디렉토리 내 파일의 절대경로

	struct dirent **dirents; //scandir로 받은 dirent 배열 포인터
	int dirent_count; //dirents의 dirent 개수

	struct stat64 st; //stat 정보 저장 변수

	while(!is_queue_empty(path_queue)){//큐가 비어있지 않다면
		dequeue(path_queue, q_path); // 큐에서 path를 빼내고 q_path에 저장.
#ifdef DEBUG
		fprintf(stdout, "debug.search:%s\n", q_path);
#endif
		//q_path로 chdir
		if(chdir(q_path) != 0){
			fprintf(stderr, "chdir error. path:%s\n", q_path);
			continue;
		}

		//현재 디렉토리에서 파일 정보 획득
		dirent_count = scandir(".", &dirents, scan_filter, alphasort);
		if(dirent_count == -1){
			fprintf(stderr, "scandir error. path:%s\n", q_path);
			continue;
		}

		/*디렉토리 내 파일마다 체크*/
		for(int i = 0 ; i < dirent_count ; i++){
			//디렉토리라면path queue에 enqueue
			if(dirents[i]->d_type == DT_DIR){
				join_path(q_path, dirents[i]->d_name, file_real_path);
				if(!is_inaccessible_dir(file_real_path)) //탐색 금지 디렉토리가 아니면
					enqueue(path_queue, file_real_path); //큐에 삽입
				free(dirents[i]);
				continue;
			}
			//파일이라면
			else{
				//파일 stat 불러오기
				if(stat64(dirents[i]->d_name, &st) != 0){
					fprintf(stderr, "[stat64() error.]\n");
					fprintf(stderr, "  path:%s/%s\n  Errno:%d, %s\n", q_path, dirents[i]->d_name, errno, strerror(errno));
				}
				//파라미터 조건들을 만족하는가?
				else if(check_file(checker_data, dirents[i]->d_name, st.st_size)){
					join_path(q_path, dirents[i]->d_name, file_real_path);//디렉토리와 파일 이름을 조합
					insert_to_duplist(dupList, file_real_path, &st);//링크드 리스트에 넣기
				}
				free(dirents[i]);
			}
		}
	}
	chdir(cwd); //작업 디렉토리를 원상복귀
	delete_path_queue(path_queue); //큐 동적 해제
	free(dirents);
};

//시작 시간과 종료  시간을 받아  초:마이크로초로 출력
void print_runtime(const struct timeval *st, const struct timeval *ed){
	long sec = ed->tv_sec - st->tv_sec;
	long usec = ed->tv_usec - st->tv_usec;
	if(usec < 0){
		sec--;
		usec += 1000000; //초를 마이크로초로 환산하여 더함
	}
	printf("Searching time: %ld:%06ld(sec:usec)\n", sec, usec);
}

//중복 파일 관리 프롬프트
int inner_prompt(DupList *duplist);

/*중복 파일 탐색 및 관리를 수행하는 함수*/
void run(const struct checker_data *checker_data, const char *root_path){
	//파일 정보가 담길 링크드리스트
	DupList duplist;
	//시작 시간 변수 st, 끝 시간 변수 ed
	struct timeval st, ed;
	realpath(TRASH_BIN_PATH, trash_bin_path);

	init_dup_list(&duplist); 
	gettimeofday(&st, NULL); //시작 시간 저장

	search(&duplist, checker_data, root_path); //검색
	remove_single_file(&duplist); //중복이 아닌 파일정보 삭제

	gettimeofday(&ed, NULL); //종료 시간 저장
	if(duplist.node_cnt == 0){//검색된 중복 파일이 없을 경우
		printf("No duplicates in %s\n", root_path);
	}
	else {
		print_dup_list(&duplist);
	}
	print_runtime(&st, &ed); //검색 시간 출력
	putchar('\n');
	if(duplist.node_cnt > 0){//검색된 중복 파일이 있는 경우
		inner_prompt(&duplist);
	}
	free_dup_list(&duplist);
}

/*중복 파일 옵션 수행 함수*/
int _d_option(DupList *duplist, int set_index, int list_index);
int _i_option(DupList *duplist, int set_index);
int _f_option(DupList *duplist, int set_index);
int _t_option(DupList *duplist, int set_index);

/*index string을 index 정수로 리턴함
 * 변환이 불가능하면 -1 리턴*/
int get_idx(const char *str){
	for(int k = 0 ; k < (int)strlen(str) ; k++){
		if(!isdigit(str[k])){
			return -1;
		}
	}
	return atoi(str);
}

int inner_prompt(DupList *duplist){
	int i; //띄어쓰기 단위 argument를 셀 변수
	int set_number;
	bool wrong; //잘못된 입력을 받았을 경우 상태를 저장하는 변수
	char userInput[100]; //표준 입력이 저장될 char배열
	char *tok;
	char *splited_str[3];
	int option_result = 0;
	while(1){
		i = 0;
		wrong=false;
		//변수 초기화

		printf(">> "); 
		fgets(userInput, sizeof(userInput), stdin); // 입력 받기
		
		//스페이스, 개행 단위로 문자열을 나눔.
		tok = strtok(userInput, " \n");
		while(tok != NULL){
			if(i >= 3){
				//최대 3개의 인자를 받을 수 있음.
				printf("too many arguments.\n");
				wrong = true;
				break;
			}
			splited_str[i++] = tok;
			tok = strtok(NULL, " \n");
		}
		if(wrong || i == 0)	//잘못되거나 입력이 없으면 반복문 재실행
			continue;
		if(strcmp(splited_str[0], "exit") == 0){
			printf(">> Back to Prompt\n");
			return 0;
		}
		if((set_number = get_idx(splited_str[0])) == -1){//인덱스가 잘못된 경우
			printf("잘못 입력하셨습니다.\n");
			continue;
		}
		else if(!(set_number > 0 && set_number <= duplist->node_cnt)){
			//set index의 범위를 벗어난 경우
			printf("[SET_INDEX]의 범위를 벗어났습니다.\n");
			continue;
		}
		else if(strcmp(splited_str[1], "d") == 0){
			int list_index;
			if(i != 3){ //인자가 3개가 아닌 경우
				printf("잘못 입력하셨습니다.\n");
				continue;
			}
			if((list_index = get_idx(splited_str[2])) == -1){ //list 인덱스가 잘못된 경우
				printf("잘못 입력하셨습니다.\n");
				continue;
			}
			else{
				option_result = _d_option(duplist, set_number, list_index);
			}
		}
		else if(strcmp(splited_str[1], "i") == 0){
			if(i != 2){ //인자가 2개가 아닌 경우
				printf("잘못 입력하셨습니다.\n");
				continue;
			}
			option_result = _i_option(duplist, set_number);
		}
		else if(strcmp(splited_str[1], "f") == 0){
			if(i != 2){ //인자가 2개가 아닌 경우
				printf("잘못 입력하셨습니다.\n");
				continue;
			}
			option_result = _f_option(duplist, set_number);
		}
		else if(strcmp(splited_str[1], "t") == 0){
			if(i != 2){ //인자가 2개가 아닌 경우
				printf("잘못 입력하셨습니다.\n");
				continue;
			}
			option_result = _t_option(duplist, set_number);
		}
		else{
			//그 어떤 옵션도 아닌 경우
			printf("잘못 입력하셨습니다.\n");
			option_result = -1;
		}
		if(option_result == 0){ //옵션을 성공적으로 수행한 경우
			remove_single_file(duplist); //단일 혹은 없는 파일의 노드 삭제
			putchar('\n');
		}
		else{
			continue;
		}
		if(duplist->node_cnt > 0){
			print_dup_list(duplist);
		}
		else{
			return 1;
		}
	}
}

/*path에 해당하는 파일 제거*/
bool remove_file(const char *path){
	int res = remove(path);
	if(res != 0){
		printf("remove error:%s\n", strerror(errno));
		return false;
	}
	return true;
}

//처음 ~ 문자를 home directory로 변환하는 함수
char *replace_home_dir(const char *origin, char *dst){
	if(strcmp(origin, "~") == 0)
		strcpy(dst, getenv("HOME"));
	else if(strncmp(origin, "~/", 2) == 0)
		sprintf(dst, "%s%s", getenv("HOME"), origin+1);
	else
		strcpy(dst, origin);
	return dst;
}

/*path에 해당하는 파일을 휴지통 경로로 옮김*/
bool move_to_trash_bin(const char *path){
	mkdir(TRASH_BIN_PATH, 0755);
	char newpos[4097];
	sprintf(newpos, "%s/%s", TRASH_BIN_PATH, strrchr(path, '/')+1);
	int num = 1;
	while(access(newpos, F_OK) == 0)//파일이 존재하면 이름 뒤에 정수를 붙임
		sprintf(newpos, "%s/%s_(%d)", TRASH_BIN_PATH, strrchr(path, '/')+1, ++num);
	int res = rename(path, newpos);
	return res == 0;
}

/*d 옵션 함수
 * set_index의 list_index번째 파일을 삭제하는 함수*/
int _d_option(DupList *duplist, int set_index, int list_index){
	struct fs_node *f_node = get_fsnode_with_index(duplist, set_index);
	if(f_node == NULL){
		printf("unknown error:fs_node is null\n");
		return -2;
	}
	if(!(list_index > 0 && list_index <= f_node->data->file_count)){
		printf("[LIST_INDEX]의 범위를 벗어났습니다.\n");
		return -1;
	}
	struct e_node *target = f_node->data->head;
	for(int i = 0 ; i < list_index ; i++)
		target = target->next;
	if(target == f_node->data->head || target == f_node->data->tail){
		printf("unknown error:e_node is head or tail\n");
		return -3;
	}
	else{
		remove_file(target->data->path); //list_index의 파일 제거
		printf("\"%s\" has been deleted in #%d\n", target->data->path, set_index);
		delete_enode(target);
		f_node->data->file_count--;
		return 0;
	}
}

/*i 옵션 함수
 * set_index의 파일 리스트의 파일을 하나하나 체크하며
 * 삭제하는 함수*/
int _i_option(DupList *duplist, int set_index){
	struct fs_node *f_node = get_fsnode_with_index(duplist, set_index);
	if(f_node == NULL){
		printf("unknown error:fs_node is null\n");
		return -2;
	}
	struct e_node *target = f_node->data->head->next;
	char input[4];
	while(target != f_node->data->tail){
		printf("Delete \"%s\"? [y/n] ", target->data->path);
		fgets(input, sizeof(input), stdin);
		if(input[strlen(input)-1] != '\n')//너무 긴 문자열을 입력받은 경우
			while(getchar() != '\n')//표준입력 버퍼를 비움
				;
		input[0] = toupper(input[0]);//첫글자가 소문자인 경우  대문자로 변경
		if(strcmp(input, "Y\n") == 0){
			remove_file(target->data->path);//파일 삭제
			target = delete_enode(target);//삭제된 노드의 다음 노드로 target에 할당
			f_node->data->file_count--;
		}
		else if(strcmp(input, "N\n") == 0){
			target = target->next;
		}
		else{
			printf("[입력 오류] y 또는 n만 입력해야 합니다 .\n");
			return 0;
		}
	}
	return 0;
}

/*mtime이 가장 최신인 file path를 제외하고  f를 수행*/
int left_cur_mtime_file(DupList *duplist, int set_index, bool (*f)(const char*), struct _each_file *data){
	struct fs_node *f_node = get_fsnode_with_index(duplist, set_index);
	if(f_node == NULL){
		printf("unknown error:fs_node is null\n");
		return -2;
	}
	struct e_node *iter = f_node->data->head->next;
	time_t max_mtime = 0;
	struct e_node *max_node = iter;
	/*mtime이 가장 큰 노드를 max_node에 할당*/
	while(iter != f_node->data->tail){
		if(max_mtime < iter->data->mtime){
			max_mtime = iter->data->mtime;
			max_node = iter;
		}
		iter = iter->next;
	}
	iter = f_node->data->head->next;
	/*max_node를 제외하고 f 수행. f가 false인 경우 에러로 취급.*/
	while(iter != f_node->data->tail){
		if(iter != max_node){
			if(!f(iter->data->path))
				printf("ERROR! while removing.\n");
			iter = delete_enode(iter); //제거된 노드의 다음 노드 할당
			f_node->data->file_count--;
		}
		else
			iter = iter->next;
	}
	data->atime = max_node->data->atime;
	data->mtime = max_node->data->mtime;
	data->path = max_node->data->path;
	return 0;
}

/*f 옵션 함수
 * set_index의 파일 리스트에서 mtime이 가장 최근인 노드를 제외하고
 * 삭제하는 함수*/
int _f_option(DupList *duplist, int set_index){
	struct _each_file leftdata;
	/*left_cur_mtime_file에 remove_file 함수 포인터를 인자로 넘겨서 실행*/
	int rtval = left_cur_mtime_file(duplist, set_index, remove_file, &leftdata);
	//남겨진 파일 정보 출력
	printf("Left file in #%d : %s (", set_index, leftdata.path);
	time_print(leftdata.mtime);
	printf(")\n");
	return rtval;
}

/*t 옵션 함수
 * set_index의 파일 리스트에서 mtime이 가장 최근인 노드를 제외하고
 * 휴지통으로 옮기는 함수*/
int _t_option(DupList *duplist, int set_index){
	struct _each_file leftdata;
	/*left_cur_mtime_file에 move_to_trash_bin함수 포인터를 인자로 넘겨서 실행*/
	int rtval = left_cur_mtime_file(duplist, set_index, move_to_trash_bin, &leftdata);
	//남겨진 파일 정보 출력
	printf("All files in #%d have moved to Trash except \"%s\" (", set_index, leftdata.path);
	time_print(leftdata.mtime);
	printf(")\n");
	return rtval;
}

#define EXT_ERR 1
#define MIN_ERR 2
#define MAX_ERR 4
#define DIR_ERR 8
#define OVERFLOW 16
#define MINOVERMAX 64 

/*checker_data에 저장되었던 extension을 동적 해제*/
void free_checker_data(struct checker_data *cp){
	if(cp->extension)
		free(cp->extension);
}

/*KB, MB, GB 가 포함된 사이즈 문자열을 long long로 변환후 리턴(바이트 단위)
 *실패시 음수값 리턴 */
int unitsize_to_offt(long long *result, const char* sizestr){
	/*사이즈 스트링의 길이가 2이하라면*/
	size_t len = strlen(sizestr);
	if(len == 0){
		return -4;
	}
	if(len <= 2){//단위가 올 수 없을 정도로 짧은 경우
		/*전부 숫자여야만 허용*/
		for(int i = 0 ; i < (int)strlen(sizestr) ; i++)
			if(!isdigit(sizestr[i]))
				return -1;
		*result = atoll(sizestr);
		return 0;
	}
	else {
		size_t numstrlen = len-2; //unit을 제외한 부분의 길이
		int flag = -1; //unit flag
		int point = -1; //소수점 위치

		/*unit을 제외한 sizestr이 실수인지 체크*/
		for(size_t i = 0 ; i < numstrlen ; i++){
			if(isdigit(sizestr[i]))
				continue;
			else if(point == -1 && sizestr[i] == '.') //소수점 최초 등장시 위치 저장.
				point = i;
			else{
				return -2;
			}
		}
		char unit[3] = {0}; //unit string 저장 배열
		strcpy(unit, sizestr+numstrlen); //unit string 복사
		if(isdigit(unit[0]) && isdigit(unit[1]))
			flag = 0; //unit 없음
		else {
		/*unit에 따라 flag 설정*/
			unit[0] = toupper(unit[0]); //전부 대문자로
			unit[1] = toupper(unit[1]);
			if(strcmp(unit, "KB") == 0)
				flag = 1;
			else if(strcmp(unit, "MB") == 0)
				flag = 2;
			else if(strcmp(unit, "GB") == 0)
				flag = 3;
			else
				return -3;
		}
		/*string to long long*/
		char pointback[10] = {0}; //소수점 뒷자리 저장을 위한 임시 배열
		*result = atoll(sizestr); //소수점 앞자리 저장
		for(int i = 0 ; i < flag*3 ; i++)
			*result *= 10; //단위별 곱셈
		if(point != -1){ //소수점 처리
			const char *pt = sizestr+point+1;
			int i = 0;
			while(i < flag*3 && *pt != '\0' && isdigit(*pt))
				pointback[i++] = *pt++;
			while(i < flag*3)
				pointback[i++] = '0';
			pointback[i] = '\0';
			*result += atoll(pointback);
		}
		return 0;
	}
}

/*명령어 인자를 checker_data 구조체 정보로 변환.
 * 성공시 0, 실패시 0이 아닌 값(매크로) 리턴*/
int check_parameter(struct checker_data *cp, char **argv){
	int res;
	long long size;
	if(strcmp(argv[1], "*") == 0) //FILE_EXTENSION 처리
		cp->extension = NULL;
	else if(strncmp(argv[1], "*.", 2) == 0){
		cp->extension = (char *)malloc(strlen(argv[1])-1);
		strcpy(cp->extension, argv[1]+2);
	}
	else
		return EXT_ERR;

	if(strcmp(argv[2], "~") == 0) //MINSIZE 처리
		cp->minsize = -1;
	else{
		res = unitsize_to_offt(&size, argv[2]);
		if(res != 0){//wrong input
			free(cp->extension);
			return MIN_ERR;
		}
		cp->minsize = size;
	}

	if(strcmp(argv[3], "~") == 0) //MAXSIZE 처리
		cp->maxsize = -1;
	else{
		res = unitsize_to_offt(&size, argv[3]);
		if(res != 0){//wrong input
			free(cp->extension);
			return MAX_ERR;
		}
		cp->maxsize = size;
	}

	if(cp->minsize != -1 && cp->maxsize != -1 &&
			cp->minsize > cp->maxsize){
		return MINOVERMAX; //minsize가 maxsize보다 큼
	}

	if(cp->minsize < -1 || cp->minsize < -1){
		return OVERFLOW;
	}

	return 0;
}

int main(int argc, char **argv){
	char home_replaced_path[4097];
	char root_real[4097];
	struct checker_data cdata;

	/*argc 처리*/
	if(argc != 5){
		printf("usage: fsha1 [FILE_EXTENSION] [MINSIZE] [MAXSIZE] [TARGET_DIRECTORY]\n");
		exit(1);
	}

	/*파라미터 정보 변환 및 에러 처리*/
	switch(check_parameter(&cdata, argv)){
		case 0:
			break;
		case MIN_ERR:
			printf("Error: [MINSIZE] is wrong.\n");
			exit(1);
		case MAX_ERR:
			printf("Error: [MAXSIZE] is wrong.\n");
			exit(1);
		case EXT_ERR:
			printf("Error: [FILE_EXTENSION] is wrong.\n");
			exit(1);
		case MINOVERMAX:
			printf("Error: MINSIZE가 MAXSIZE보다 큽니다.\n");
			exit(1);
		case OVERFLOW:
			printf("Error: overflowed.\n");
			exit(1);
		default:
			exit(1);
	}
	
	/*$HOME 대체 처리*/
	replace_home_dir(argv[4], home_replaced_path);	

	/*[TARGET_DIRECTORY] 절대 경로 변환*/
	if(realpath(home_replaced_path, root_real) == NULL){
		printf("Error: [TARGET_DIRECTORY] error. %s\n", strerror(errno));
		exit(1);
	}
	struct stat64 st;
	/*stat64로 TARGET_DIRECTORY 정보를 st에 저장*/
	if(stat64(home_replaced_path, &st)){
		printf("Error: [TARGET_DIRECTORY] error. %s\n", strerror(errno));
		exit(1);
	}
	if(!S_ISDIR(st.st_mode)){ //디렉토리가 아니면
		printf("Error: [TARGET_DIRECTORY] error. It is not a directory.\n");
		exit(1);
	}

	/*작업 실행*/
	run(&cdata, root_real);

	/*checker data 동적할당 해제 */
	free_checker_data(&cdata);
	exit(0);
}

