# sha_hash_finder_beta
`sha_hash_finder_beta`는 
- 지정된 디렉토리에서
- **해쉬값**이 같은 파일을 모두 검색해
- 중복을 **제거**하는 프롬프트 기반 유틸리티 프로그램입니다.

 > 이 프로그램은 ([LinuxFileComparer](https://github.com/simjeehoon/LinuxFileComparer)) 의 베타 버전입니다.

## 개발 언어 및 기술 스택
- `C`언어
- `Linux system call` 사용
- 32비트/64비트 시스템에서도 Large file을 검색할 수 있게 적용.
- `SHA` 및 `MD5` 해쉬 라이브러리 사용.

## 프로그램 사용 방법
### 사용 헤더
`openssl/sha.h` 및 `openssl/md5.h`를 사용합니다. 
- **Linux, Ubuntu** : `sudo apt-get install libssl-dev` 로 라이브러리 설치 필요
- **Linux, Fedora** : `sudo dnf-get install libssl-devel` 로 라이브러리 설치 필요
- **MacOS** : `homebrew` ([https://brew.sh/](https://brew.sh/) 참고) 설치 -> `% brew install openssl`

![만일 라이브러리가 없다면](https://github.com/simjeehoon/src_repository/blob/master/sha_hash_finder_beta/master/nolib_error.png?raw=true)
    만일 라이브러리를 설치하지 않으면 위와 같이 make로 컴파일중 에러가 발생합니다.


### 컴파일
1. `make`를 이용하여 컴파일 합니다.
2. `ssu_sdup`를 실행합니다.


### 사용방법
`ssu_sdup`를 실행하고 아래 명령어를 입력하면 됩니다.

```
fmd5/fsha1 [파일_확장자] [최소_크기] [최대_크기] [대상_디렉터리]

>>   [집합_인덱스] [옵션 ... ]
```
옵션
1. **d** [목록_인덱스]: 지정된 [목록_인덱스] 파일을 삭제합니다.
2. **i** 삭제하기 전에 **확인(승인)**을 요청합니다.
3. **f** 가장 최근에 수정된 파일을 제외하고 강제로 삭제합니다.
4. **t** 가장 최근에 수정된 파일을 제외하고 휴지통으로 이동합니다.

> 크기 입력시 숫자만 입력해도 되지만, <br> `KB`, `MB`, `GB`의 단위를 끝에 붙여도 됩니다.<br> 아래 사용 예시를 참고해주세요.

### 사용 예시
![b2](https://github.com/simjeehoon/src_repository/blob/master/sha_hash_finder_beta/master/b2.png?raw=true)
`1 d 3`은  identical file set 1에서 3번째 인덱스 파일을 지우겠다는 의미입니다.

![b3](https://github.com/simjeehoon/src_repository/blob/master/sha_hash_finder_beta/master/b3.png?raw=true)

i 옵션을 이용하여 set의 중복 파일을 일일이 물어보며 지울 수 있습니다.

t 옵션을 이용할 경우 아래와 같이 같은 디렉토리 내에 .trash_bin이라는 디렉토리가 생기게 되며, 가장 최근에 수정한 파일을 제외한 나머지 파일들은 여기로 이동합니다.

f 옵션을 이용하면 t 옵션과 같은 방식으로 동작하나, 휴지통으로 이동하지 않고 즉시 제거됩니다.

![b4](https://github.com/simjeehoon/src_repository/blob/master/sha_hash_finder_beta/master/b4.png?raw=true)

전체 파일을 검색한 모습입니다.

![예시](https://github.com/simjeehoon/src_repository/blob/master/sha_hash_finder_beta/master/yesi1.png?raw=true)


## 설계 노트
![클래스 다이어그램](https://github.com/simjeehoon/src_repository/blob/master/sha_hash_finder_beta/master/class_diagram.png?raw=true)

 > 위의 클래스 다이어그램은 이 프로그램이 어떻게 구현되었는지 나타냅니다.
   - `struct _each_file`은 `struct e_node`의 데이터입니다.
   - `struct e_node`는 개별 파일의 링크드리스트 노드입니다.
   - `struct_identical_list`는 해쉬가 같은 개별 파일들의 그룹입니다. 이 그룹은 링크드리스트이며, `head`와 `tail`은 `struct e_node` 의 포인터입니다.
   - `struct fs_node`는 `struct_identical_list`를 데이터로 갖는 링크드리스트 노드입니다.
   - `DupList`는 `struct_identical_list`들을 데이터로 갖는 링크드리스트입니다. 즉, 해쉬가 같은 그룹끼리 `struct_identical_list`를 형성합니다.

---

해당 프로그램은 차후 쓰레드 적용 프로그램 ([LinuxFileComparer](https://github.com/simjeehoon/LinuxFileComparer)) 의 베타 버전입니다.

LinuxFileComparer의 베타버전이므로 성능보다는 구현에 초점을 두었습니다.
 - 이 프로그램은 단일 쓰레드로 동작합니다. 
 - 동일 크기의 파일이 2번째로 발견된 이후부터 해쉬 계산을 하도록 짜여졌습니다. hash 함수의 코스트가 비싸기 때문입니다.
 - fork-exec을 통해 개별 프로그램을 쉘 프로그램인 `ssu_sdup`으로 실행합니다.

