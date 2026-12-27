/* What linux.c and macos.m give to posix.c. */
#ifndef BACT_POSIX_H
#define BACT_POSIX_H

#include "bact.h"

#include <sys/types.h>

int bact_peer_uid(int fd, uid_t *uid);
/* Paths of the socket and lock, in a folder that only this user can enter. */
int32_t bact_instance_paths(const char *id, char *sock, char *lock, size_t cap);
void bact_primary_started(void);
void bact_primary_stopped(void);

#endif
