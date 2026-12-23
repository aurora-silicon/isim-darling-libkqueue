"""EVFILT_MACHPORT: a knote stays while its event is on its way, however often its deletion is asked for.

A deletion that gets EINPROGRESS is deferred: the event still comes, and until the owner has it libdispatch keeps the
source. It may ask again before that, and takes every other answer for "deleted" and frees the source. The event says
that it is the last one (EV_ONESHOT): only then does libdispatch end a canceled Mach channel. It doesn't say EV_DELETE,
which would mean that the knote is gone, and its owner would never delete it.

The moment is hard to hit with a real server (machport-late-delete.c tries). Here libkqueue's own sources run on Linux
with a stand-in for darlingserver that takes the message first and sends the event later, with the deletion in between.
Run: python3 test/machport_deferred_delete.py
"""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def part(source, first, last):
    start = source.index(first)
    return source[start:source.index(last, start)]


# What libkqueue takes from the headers of Darwin, Darling and darlingserver
HEADERS = {
    'sys/event.h': r'''
#pragma once
#include <stdint.h>
struct timespec;
struct kevent { uintptr_t ident; int16_t filter; uint16_t flags; uint32_t fflags; intptr_t data; void* udata; };
struct kevent64_s { uint64_t ident; int16_t filter; uint16_t flags; uint32_t fflags; int64_t data; uint64_t udata, ext[2]; };
struct kevent_qos_s { uint64_t ident; int16_t filter; uint16_t flags; int32_t qos; uint64_t udata; uint32_t fflags, xflags;
	int64_t data; uint64_t ext[4]; };
int kevent64(int, const struct kevent64_s*, int, struct kevent64_s*, int, unsigned int, const struct timespec*);
#define EVFILT_READ (-1)
#define EVFILT_WRITE (-2)
#define EVFILT_VNODE (-4)
#define EVFILT_PROC (-5)
#define EVFILT_SIGNAL (-6)
#define EVFILT_TIMER (-7)
#define EVFILT_MACHPORT (-8)
#define EVFILT_USER (-10)
#define EVFILT_SYSCOUNT 18
#define EV_ADD 0x0001
#define EV_DELETE 0x0002
#define EV_ENABLE 0x0004
#define EV_DISABLE 0x0008
#define EV_ONESHOT 0x0010
#define EV_CLEAR 0x0020
#define EV_RECEIPT 0x0040
#define EV_DISPATCH 0x0080
#define EV_UDATA_SPECIFIC 0x0100
#define EV_DISPATCH2 (EV_DISPATCH | EV_UDATA_SPECIFIC)
#define EV_VANISHED 0x0200
#define EV_ERROR 0x4000
#define EV_EOF 0x8000
#define KEVENT_FLAG_IMMEDIATE 1
#define KEVENT_FLAG_ERROR_EVENTS 2
#define NOTE_DELETE 1
#define NOTE_WRITE 2
#define NOTE_EXTEND 4
#define NOTE_ATTRIB 8
#define NOTE_LINK 16
#define NOTE_RENAME 32
#define NOTE_FFNOP 0
#define NOTE_FFAND 0x40000000
#define NOTE_FFOR 0x80000000
#define NOTE_FFCOPY 0xc0000000
#define NOTE_TRIGGER 0x01000000
''',
    'mach/message.h': r'''
#include <stdint.h>
typedef struct { uint32_t bits; } mach_msg_header_t;
#define MACH_MSG_SUCCESS 0
#define MACH_RCV_MSG 2
#define MACH_RCV_LARGE 4
#define MACH_RCV_TOO_LARGE 0x10004004
''',
    'darling/emulation/common/base.h': '',
    'darling/emulation/common/simple.h': '#define __simple_kprintf(...) ((void) 0)\n',
    'darling/emulation/linux_premigration/ext/for-libkqueue.h':
        'int _dserver_rpc_kqchan_mach_port_open_4libkqueue(uint32_t, void*, uint64_t, uint64_t, int*);\n',
    'darlingserver/rpc-supplement.h': r'''
#pragma once
#include <stdint.h>
typedef enum { dserver_kqchan_msgnum_notification = 1, dserver_kqchan_msgnum_mach_port_modify, dserver_kqchan_msgnum_mach_port_read,
	dserver_kqchan_msgnum_mach_port_arm = 6, dserver_kqchan_msgnum_mach_port_event, dserver_kqchan_msgnum_mach_port_detach } dserver_kqchan_msgnum_t;
typedef struct { dserver_kqchan_msgnum_t number; int pid, tid; } dserver_kqchan_callhdr_t;
typedef struct { dserver_kqchan_msgnum_t number; int code; } dserver_kqchan_replyhdr_t;
typedef struct { dserver_kqchan_callhdr_t header; } dserver_kqchan_call_notification_t, dserver_kqchan_call_mach_port_detach_t;
typedef struct { dserver_kqchan_callhdr_t header; uint64_t receive_buffer, receive_buffer_size, saved_filter_flags; } dserver_kqchan_call_mach_port_modify_t;
typedef struct { dserver_kqchan_callhdr_t header; uint64_t default_buffer, default_buffer_size; } dserver_kqchan_call_mach_port_read_t;
typedef struct { dserver_kqchan_callhdr_t header; uint64_t shared_state, default_buffer, default_buffer_size; } dserver_kqchan_call_mach_port_arm_t;
typedef struct { dserver_kqchan_replyhdr_t header; } dserver_kqchan_reply_mach_port_modify_t, dserver_kqchan_reply_mach_port_detach_t;
struct dserver_kev { uint64_t ident; int16_t filter; uint16_t flags; int32_t qos; uint64_t udata; uint32_t fflags, xflags; int64_t data; uint64_t ext[4]; };
typedef struct { dserver_kqchan_replyhdr_t header; struct dserver_kev kev; } dserver_kqchan_reply_mach_port_read_t;
typedef struct { dserver_kqchan_replyhdr_t header; uint32_t kind, sequence, flags; struct dserver_kev kev; } dserver_kqchan_mach_port_event_t;
typedef struct { uint32_t armed, sequence, wanted, thread; } dserver_kqchan_mach_port_shared_t;
enum { dserver_kqchan_mach_port_event_unprocessed, dserver_kqchan_mach_port_event_processed, dserver_kqchan_mach_port_event_none };
#define DSERVER_KQCHAN_MACH_PORT_MORE 1
''',
}

BEFORE = r'''
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static void* test_malloc(size_t n) { return malloc(n); }
static void* test_calloc(size_t n, size_t m) { return calloc(n, m); }
static void* test_realloc(void* p, size_t n) { return realloc(p, n); }
static void test_free(void* p) { free(p); }
#define timer_t kq_timer_t
long sys_thread_selfid(void) { return gettid(); }
int DEBUG_KQUEUE;
char* KQUEUE_DEBUG_IDENT = "test";
pthread_mutex_t kq_mtx = PTHREAD_MUTEX_INITIALIZER;
'''

HARNESS = r'''
void* __darling_kqueue_malloc(size_t n) { return test_malloc(n); }
void* __darling_kqueue_calloc(size_t n, size_t m) { return test_calloc(n, m); }
void* __darling_kqueue_realloc(void* p, size_t n) { return test_realloc(p, n); }
void __darling_kqueue_free(void* p) { test_free(p); }
int __close_for_kqueue(int fd) { return close(fd); }

const struct kqueue_vtable kqops = {
	.kevent_wait = linux_kevent_wait,
	.kevent_copyout = linux_kevent_copyout,
	.kevent_wait_enter = linux_machport_wait_enter,
	.kevent_wait_exit = linux_machport_wait_exit,
	.kevent_copyout_qos = linux_kevent_copyout_qos,
};
static struct kqueue the_kq;
struct kqueue* kqueue_lookup(int fd) { return &the_kq; }
void kqueue_addref(struct kqueue* kq) { atomic_inc(&kq->kq_ref); }
void kqueue_delref(struct kqueue* kq) { atomic_dec(&kq->kq_ref); }
char* epoll_event_dump(struct epoll_event* ev) { return ""; }
const char* filter_name(short id) { return "EVFILT_MACHPORT"; }
int filter_lookup(struct filter** filt, struct kqueue* kq, short id) { *filt = &kq->kq_filt[~id]; return 0; }

/* darlingserver: one channel. It sees that a thread waits for the knote, takes the message off the port, and sends the event */
#define BUFFER 0x1234
static int server_fd;
static dserver_kqchan_mach_port_shared_t* shared;
static uint64_t buffer;
static pthread_mutex_t server_lock = PTHREAD_MUTEX_INITIALIZER;
static bool taking, detach_waits;

static void reply_detach(void)
{
	dserver_kqchan_reply_mach_port_detach_t reply = { { dserver_kqchan_msgnum_mach_port_detach, 0 } };
	send(server_fd, &reply, sizeof(reply), MSG_NOSIGNAL);
}
static void* server(void* arg)
{
	union { dserver_kqchan_callhdr_t header; dserver_kqchan_call_mach_port_arm_t arm; char bytes[256]; } call;
	const int fd = (int) (intptr_t) arg;
	while (recv(fd, &call, sizeof(call), 0) > 0) {
		pthread_mutex_lock(&server_lock);
		if (call.header.number == dserver_kqchan_msgnum_mach_port_arm) {
			buffer = call.arm.default_buffer;
			__atomic_store_n(&shared, (void*) (uintptr_t) call.arm.shared_state, __ATOMIC_RELEASE);
		} else if (call.header.number == dserver_kqchan_msgnum_mach_port_detach) {
			detach_waits = taking;
			if (!taking)
				reply_detach();
		} else if (call.header.number == dserver_kqchan_msgnum_mach_port_read) {
			dserver_kqchan_reply_mach_port_read_t reply = { { dserver_kqchan_msgnum_mach_port_read, 0xdead } };
			send(fd, &reply, sizeof(reply), MSG_NOSIGNAL);
		}
		pthread_mutex_unlock(&server_lock);
	}
	close(fd);
	return NULL;
}
int _dserver_rpc_kqchan_mach_port_open_4libkqueue(uint32_t port, void* b, uint64_t size, uint64_t fflags, int* out)
{
	int fds[2];
	pthread_t thread;
	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds) < 0)
		return -errno;
	*out = fds[0];
	server_fd = fds[1];
	shared = NULL;
	pthread_create(&thread, NULL, server, (void*) (intptr_t) fds[1]);
	pthread_detach(thread);
	return 0;
}
static bool server_takes(void)
{
	for (int i = 0; i < 2000; i++, usleep(1000)) {
		dserver_kqchan_mach_port_shared_t* s = __atomic_load_n(&shared, __ATOMIC_ACQUIRE);
		if (s == NULL || __atomic_load_n(&s->armed, __ATOMIC_SEQ_CST) == 0)
			continue;
		pthread_mutex_lock(&server_lock);
		taking = true;
		__atomic_add_fetch(&s->sequence, 1, __ATOMIC_SEQ_CST);
		if (__atomic_load_n(&s->armed, __ATOMIC_SEQ_CST) != 0) {
			*(uint32_t*) (uintptr_t) buffer = BUFFER;
			pthread_mutex_unlock(&server_lock);
			return true;
		}
		abort(); /* the test's threads are quiet here */
	}
	return false;
}
static uint32_t kind = dserver_kqchan_mach_port_event_processed, result = MACH_MSG_SUCCESS;
static bool vanished; /* the port's receive right is gone: the event says only that */
static void server_sends(void)
{
	pthread_mutex_lock(&server_lock);
	dserver_kqchan_mach_port_event_t event = { .header = { dserver_kqchan_msgnum_mach_port_event, 0 }, .kind = kind, .sequence = shared->sequence,
		.kev = { .fflags = result, .data = 4, .ext = { buffer, 4 } } };
	if (vanished)
		event.kev = (struct dserver_kev) { .flags = EV_DISPATCH2 | EV_ONESHOT | EV_VANISHED };
	send(server_fd, &event, sizeof(event), MSG_NOSIGNAL);
	taking = false;
	if (detach_waits)
		reply_detach();
	detach_waits = false;
	pthread_mutex_unlock(&server_lock);
}
static void* sends_later(void* unused) { usleep(30000); server_sends(); return NULL; }

/* the program: one thread waits for events, the other one adds and deletes */
#define PORT 0x903
#define UDATA 0x7000
static int kinds, events, wrong, stop, last_flags, destroyed;
void mach_msg_destroy(mach_msg_header_t* message)
{
	if (message->bits != BUFFER)
		__atomic_add_fetch(&wrong, 1, __ATOMIC_ACQ_REL);
	__atomic_add_fetch(&destroyed, 1, __ATOMIC_ACQ_REL);
}
static void* waiter(void* unused)
{
	while (!__atomic_load_n(&stop, __ATOMIC_ACQUIRE)) {
		struct kevent64_s out[4];
		struct timespec wait = { 0, 200000000 };
		int n = kevent64(0, NULL, 0, out, 4, 0, &wait);
		for (int i = 0; i < n; i++) {
			if (out[i].ident != PORT || out[i].udata != UDATA || ((out[i].flags & EV_DELETE) ? out[i].ext[0] != 0 || out[i].fflags != 0 || out[i].data != 0
					: vanished ? !(out[i].flags & EV_VANISHED) : *(uint32_t*) (uintptr_t) out[i].ext[0] != BUFFER))
				__atomic_add_fetch(&wrong, 1, __ATOMIC_ACQ_REL);
			__atomic_store_n(&last_flags, out[i].flags, __ATOMIC_RELEASE);
			__atomic_add_fetch(&events, 1, __ATOMIC_ACQ_REL);
		}
	}
	return NULL;
}
static int change(uint16_t flags)
{
	struct kevent64_s ch = { .ident = PORT, .filter = EVFILT_MACHPORT, .flags = flags | kinds, .fflags = MACH_RCV_MSG, .udata = UDATA };
	return kevent64(0, &ch, 1, NULL, 0, 0, NULL) < 0 ? errno : 0;
}
static int count(int wanted)
{
	for (int i = 0; i < 1000 && __atomic_load_n(&events, __ATOMIC_ACQUIRE) < wanted; i++)
		usleep(1000);
	usleep(50000); /* and no more */
	return __atomic_load_n(&events, __ATOMIC_ACQUIRE);
}
static pthread_t waiting;
static int enable; /* 1: the source is enabled after its deletion was deferred, 2: and deleted before its last event is out */
static void quiet(bool yes)
{
	__atomic_store_n(&stop, yes, __ATOMIC_RELEASE);
	if (yes)
		pthread_join(waiting, NULL);
	else
		pthread_create(&waiting, NULL, waiter, NULL);
}
static int failed;
static void expect(const char* what, int got, int wanted)
{
	if (got == wanted)
		return;
	failed = 1;
	printf("%s: %d, not %d\n", what, got, wanted);
}

static void run(const char* what, int before)
{
	pthread_t later;
	const bool late = !strcmp(what, "late");
	const int gone = destroyed;

	expect("add", change(EV_ADD | EV_ENABLE), 0);
	if (!strcmp(what, "none")) {
		expect("delete", change(EV_DELETE), 0);
		expect("events", count(before) - before, 0);
		return;
	}
	expect("a thread waits", server_takes(), true);
	if (!strcmp(what, "delivered")) {
		server_sends();
		expect("events", count(before + 1) - before, 1);
	} else
		pthread_create(&later, NULL, sends_later, NULL);
	if (!strcmp(what, "reported")) {
		pthread_join(later, NULL);
		expect("events", count(before + 1) - before, 1);
		expect("the owner's delete", change(EV_DELETE | EV_ENABLE), 0);
		return;
	}
	if (!strcmp(what, "nothing taken")) {
		expect("delete", change(EV_DELETE), 0);
		pthread_join(later, NULL);
		expect("events", count(before) - before, 0);
		return;
	}
	if (!strcmp(what, "last")) {
		/* only the owner deletes a knote like this, and frees what udata points to; others get the event */
		const int wanted = kinds ? 0 : 1;
		expect("the owner's delete", change(EV_DELETE | (kinds ? EV_ENABLE : 0)), 0);
		pthread_join(later, NULL);
		expect("events", count(before + wanted) - before, wanted);
		/* a message that nobody gets gives its rights back: somebody may wait for the answer */
		expect("messages destroyed", destroyed - gone, 1 - wanted);
		return;
	}
	expect("delete", change(EV_DELETE), EINPROGRESS);
	expect("delete again", change(EV_DELETE), EINPROGRESS);
	if (late)
		pthread_join(later, NULL);
	expect("events", count(before + 1) - before, 1);
	/* the event says that it is the last one, unless it came before anyone asked for the deletion; a reply's always does */
	const int last = strcmp(what, "delivered") ? EV_ONESHOT : kinds & EV_ONESHOT;
	expect("the event's flags", last_flags & (EV_DISPATCH2 | EV_DELETE | EV_ONESHOT), EV_DISPATCH2 | last);
	if (!strcmp(what, "delivered") && enable) {
		/* the thread that had the event is done with it, and enables a source that is canceled: one more event ends it */
		if (enable == 2)
			quiet(true);
		expect("the late enable", change(EV_ENABLE), 0);
		if (enable == 2) {
			/* its owner may delete it before that */
			expect("another one", change(EV_ENABLE), 0);
			expect("delete", change(EV_DELETE), 0);
			quiet(false);
		}
		expect("events with the last one", count(before + 3 - enable) - before, 3 - enable);
		if (enable == 1)
			expect("the last event's flags", last_flags, EV_DISPATCH2 | EV_DELETE | EV_ONESHOT);
		expect("delete after the last event", change(EV_DELETE), ENOENT);
		return;
	}
	expect("delete with the event at hand", change(EV_DELETE), EINPROGRESS);
	expect("the owner's delete", change(EV_DELETE | EV_ENABLE), 0);
	expect("delete after the end", change(EV_DELETE), ENOENT);
	expect("events after the end", count(before + 1) - before, 1);
	expect("messages destroyed", destroyed - gone, 0);
}

int main(int argc, char** argv)
{
	struct filter* filt = &the_kq.kq_filt[~EVFILT_MACHPORT];

	alarm(15);
	kinds = !strcmp(argv[2], "reply") ? EV_DISPATCH2 | EV_ONESHOT | EV_VANISHED : !strcmp(argv[2], "channel") ? EV_DISPATCH2 : 0;
	if (argc > 3 && !strcmp(argv[3], "none"))
		kind = dserver_kqchan_mach_port_event_none;
	else if (argc > 3 && !strcmp(argv[3], "vanished"))
		vanished = true;
	else if (argc > 3 && !strncmp(argv[3], "enable", 6))
		enable = argv[3][6] ? 2 : 1;
	else if (argc > 3)
		result = MACH_RCV_TOO_LARGE;
	pthread_once(&epevt_once, tls_setup);
	tracing_mutex_init(&the_kq.kq_mtx, NULL);
	the_kq.kq_id = epoll_create1(0);
	the_kq.kq_mp_wakefd = -1;
	the_kq.kq_ref = 1;
	*filt = evfilt_machport;
	filt->kf_kqueue = &the_kq;
	pthread_rwlock_init(&filt->kf_knote_mtx, NULL);
	quiet(false);
	/* the same port and source again and again, as libdispatch's freed and reused ones */
	for (int i = 0; i < 5 && !failed; i++)
		run(argv[1], events);
	quiet(true);
	expect("wrong events", wrong, 0);
	return failed;
}
'''


class DeferredDelete(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        for name, text in HEADERS.items():
            path = tmp / 'include' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        platform = (ROOT / 'src/linux/platform.c').read_text()
        kqueue = (ROOT / 'src/common/kqueue.c').read_text()
        (tmp / 'test.c').write_text('\n'.join([
            BEFORE,
            *(f'#include "{ROOT}/{f}"' for f in ('src/common/knote.c', 'src/common/kevent.c', 'src/linux/machport.c')),
            part(platform, 'static pthread_key_t epevt_key;', 'const struct kqueue_vtable'),
            part(platform, 'static void tls_setup(void)', 'int\nlinux_kqueue_init('),
            part(platform, 'static int\nlinux_kevent_wait_hires(', 'int\nlinux_eventfd_init('),
            part(kqueue, 'void kqueue_cleanup(', '\n}\n') + '\n}\n',
            HARNESS]))
        cls.binary = tmp / 'test'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu99', '-O1', '-g', '-w', '-fsanitize=address,undefined', '-D_GNU_SOURCE', '-DNDEBUG',
                        '-DDARLING=1', '-DHAVE_SYS_EVENTFD_H=1', '-Dkevent=kevent_impl', '-Dkevent64=kevent64_impl', '-I', str(tmp / 'include'),
                        '-I', str(ROOT / 'include'), '-o', str(cls.binary), str(tmp / 'test.c'), '-lpthread'], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, *args, sources=('reply', 'channel')):
        for source in sources:
            with self.subTest(source=source):
                run = subprocess.run([str(self.binary), args[0], source, *args[1:]], capture_output=True, text=True, timeout=20)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr[-3000:])

    def test_event_on_its_way(self):
        self.check('late')

    def test_owner_deletes_at_once(self):
        self.check('last')

    def test_plain_knote_keeps_its_event(self):
        self.check('last', sources=('plain',))

    def test_event_delivered(self):
        self.check('delivered')

    def test_enabled_after_the_deletion_was_deferred(self):
        self.check('delivered', 'enable')

    def test_deleted_before_the_last_event(self):
        self.check('delivered', 'enable, delete')

    def test_no_event(self):
        self.check('none')

    def test_the_server_found_nothing(self):
        self.check('nothing taken', 'none')

    def test_no_word_of_a_dead_port_after_the_deletion(self):
        self.check('nothing taken', 'vanished')

    def test_a_dead_port_is_reported(self):
        self.check('reported', 'vanished')

    def test_the_message_is_still_in_the_port(self):
        self.check('nothing taken', 'too large')


if __name__ == '__main__':
    unittest.main()
