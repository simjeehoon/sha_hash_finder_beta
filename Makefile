EXCUTABLE_FILES = ssu_sdup help fmd5 fsha1
LARGE_OPTION = -D_LARGEFILE64_SOURCE

ok : $(EXCUTABLE_FILES)
	@echo compile success!

ssu_sdup: ssu_sdup.c
	gcc -o $@ ssu_sdup.c 

help: ssu_help.c
	gcc -o $@ ssu_help.c

fmd5: ssu_find-md5.c path_queue.o 
	gcc $(LARGE_OPTION) -o $@ ssu_find-md5.c path_queue.o -lcrypto

fsha1: ssu_find-sha1.c path_queue.o 
	gcc $(LARGE_OPTION) -o $@ ssu_find-sha1.c path_queue.o -lcrypto

path_queue.o: path_queue.c path_queue.h
	gcc -c path_queue.c

clean:
	rm path_queue.o $(EXCUTABLE_FILES)

