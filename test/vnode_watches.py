"""EVFILT_VNODE: what a file watch reports, and what it doesn't wake anybody for.

libkqueue's own sources run on Linux, with real files and inotify; only what they take from Darwin and Darling is
replaced (see machport_deferred_delete.py). What is expected is what XNU's bsd/vfs/kpi_vfs.c posts.
Run: python3 test/vnode_watches.py
"""
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest

from machport_deferred_delete import BEFORE, HEADERS, ROOT, part

SYSCALL = r'''
#include <sys/syscall.h>
static int linux_syscall(long nr, long a, long b, long c, long d, long e, long f)
{
	const long r = syscall(nr, a, b, c, d, e, f);
	return r < 0 ? -errno : r;
}
int __linux_syscall(int nr, long a, long b, long c, long d, long e, long f) { return linux_syscall(nr, a, b, c, d, e, f); }
'''

HARNESS = r'''
#include <poll.h>
void* __darling_kqueue_malloc(size_t n) { return test_malloc(n); }
void* __darling_kqueue_calloc(size_t n, size_t m) { return test_calloc(n, m); }
void* __darling_kqueue_realloc(void* p, size_t n) { return test_realloc(p, n); }
void __darling_kqueue_free(void* p) { test_free(p); }
int __close_for_kqueue(int fd) { return close(fd); }
int _dserver_rpc_kqchan_mach_port_open_4libkqueue(uint32_t port, void* b, uint64_t size, uint64_t fflags, int* out) { return -ENOSYS; }
const struct kqueue_vtable kqops = {
	.kevent_wait = linux_kevent_wait,
	.kevent_copyout = linux_kevent_copyout,
	.kevent_wait_enter = linux_machport_wait_enter,
	.kevent_wait_exit = linux_machport_wait_exit,
	.kevent_copyout_qos = linux_kevent_copyout_qos,
};
void mach_msg_destroy(mach_msg_header_t* message) {} /* (no ports here) */
static struct kqueue the_kq;
struct kqueue* kqueue_lookup(int fd) { return &the_kq; }
void kqueue_addref(struct kqueue* kq) { atomic_inc(&kq->kq_ref); }
void kqueue_delref(struct kqueue* kq) { atomic_dec(&kq->kq_ref); }
char* epoll_event_dump(struct epoll_event* ev) { return ""; }
const char* filter_name(short id) { return "EVFILT_VNODE"; }
int filter_lookup(struct filter** filt, struct kqueue* kq, short id) { *filt = &kq->kq_filt[~id]; return 0; }

#define ALL (NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK | NOTE_RENAME)
static int failed;
static void expect(const char* what, int got, int wanted)
{
	if (got == wanted)
		return;
	failed = 1;
	printf("%s: %#x, not %#x\n", what, got, wanted);
}
static int watch(const char* path, uint32_t fflags)
{
	const int fd = open(path, O_RDONLY);
	struct kevent64_s ch = { .ident = fd, .filter = EVFILT_VNODE, .flags = EV_ADD | EV_CLEAR, .fflags = fflags };
	expect("a watch", kevent64(0, &ch, 1, NULL, 0, 0, NULL), 0);
	return fd;
}
/* what the watch of fd has reported since the last look, once nothing more comes */
static uint32_t reported(int fd)
{
	static uint32_t seen[256];
	for (int quiet = 0; quiet < 2; ) {
		struct kevent64_s out[8];
		struct timespec wait = { 0, 20000000 };
		const int n = kevent64(0, NULL, 0, out, 8, 0, &wait);
		for (int i = 0; i < n; i++)
			seen[out[i].ident] |= out[i].fflags;
		quiet = n > 0 ? 0 : quiet + 1;
	}
	const uint32_t all = seen[fd];
	seen[fd] = 0;
	return all;
}
static void append(const char* path, int times)
{
	const int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
	while (times-- > 0)
		(void) !write(fd, "x", 1);
	close(fd);
}

static void events(void)
{
	append("file", 1);
	const int fd = watch("file", ALL), dir = watch(".", ALL);
	expect("nothing happened", reported(fd), 0);
	append("file", 1);
	expect("written", reported(fd), NOTE_WRITE | NOTE_EXTEND);
	utimensat(AT_FDCWD, "file", NULL, 0);
	expect("touched", reported(fd), NOTE_ATTRIB);
	rename("file", "other");
	expect("renamed", reported(fd) & ~NOTE_ATTRIB, NOTE_RENAME);
	append("new", 0);
	expect("a new entry in the directory", reported(dir), NOTE_WRITE);
}
static void instance(void)
{
	append("file", 1);
	watch("file", ALL);
	const int ifd = the_kq.kq_filt[~EVFILT_VNODE].kf_data->ifd;
	expect("closed in a started program", fcntl(ifd, F_GETFD) & FD_CLOEXEC, FD_CLOEXEC);
	expect("never waits", fcntl(ifd, F_GETFL) & O_NONBLOCK, O_NONBLOCK);
}
/* what happens to a file in a watched directory reaches the directory's watch only when the file comes or goes */
static bool woken(int fd)
{
	struct pollfd p = { .fd = the_kq.kq_id, .events = POLLIN };
	const bool woken = poll(&p, 1, 0) > 0;
	expect("reported", reported(fd), 0);
	return woken;
}
static void directory(void)
{
	append("file", 1);
	const int plain = watch(".", NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE);
	append("file", 3);
	expect("a write wakes the process", woken(plain), false);
	unlink("file");
	expect("the file goes", reported(plain), NOTE_WRITE);
	append("file", 0);
	expect("the file comes", reported(plain), NOTE_WRITE);
	rename("file", "other");
	expect("the file gets another name", reported(plain), NOTE_WRITE);
	mkdir("sub", 0700);
	expect("a directory comes", reported(plain), NOTE_WRITE);
	chmod("other", 0600);
	expect("a file's attributes wake the process", woken(plain), false);
	const int all = watch(".", ALL);
	chmod("other", 0640);
	expect("a file's attributes", reported(all), 0);
	chmod(".", 0750);
	expect("its own attributes", reported(all), NOTE_ATTRIB);
	/* a directory in it goes: fewer links, but the directory is still there */
	struct stat with, without;
	stat(".", &with);
	rmdir("sub");
	stat(".", &without);
	expect("this file system counts a directory's links", without.st_nlink < with.st_nlink, true);
	expect("a directory goes", reported(all), NOTE_WRITE);
	reported(plain);
	chmod(".", 0700);
	expect("its attributes after that", reported(all), NOTE_ATTRIB | NOTE_LINK);
	expect("nothing for who didn't ask for attributes", reported(plain), 0);
}
/* two files change in turn until the kernel keeps no more events; then two others change, and those events are lost */
static void overflow(void)
{
	int most = 16384, a, b;
	FILE* limit = fopen("/proc/sys/fs/inotify/max_queued_events", "r");
	if (limit != NULL) {
		(void) !fscanf(limit, "%d", &most);
		fclose(limit);
	}
	append("a", 1);
	append("b", 1);
	append("last", 1);
	append("touched", 1);
	append("same", 1);
	watch("a", NOTE_WRITE);
	watch("b", NOTE_WRITE);
	const int last = watch("last", NOTE_WRITE), touched = watch("touched", ALL), same = watch("same", ALL);
	a = open("a", O_WRONLY);
	b = open("b", O_WRONLY);
	for (int i = 0; i <= most / 2; i++) {
		(void) !pwrite(a, "x", 1, 0);
		(void) !pwrite(b, "x", 1, 0);
	}
	append("last", 1);
	utimensat(AT_FDCWD, "touched", NULL, 0);
	close(open("same", O_RDONLY));
	expect("the change that got lost", reported(last), NOTE_WRITE);
	expect("the touch that got lost", reported(touched), NOTE_WRITE | NOTE_ATTRIB);
	expect("a file that did not change", reported(same), 0);
	append("same", 1);
	expect("and afterwards", reported(same), NOTE_WRITE | NOTE_EXTEND);
	expect("nothing more", reported(last) | reported(touched), 0);
}
/* a file is written and then loses its name; the second event is lost, and the first one is looked at after both */
static void overtaken(void)
{
	append("file", 1);
	link("file", "other");
	const int fd = watch("file", ALL);
	struct evfilt_data* d = the_kq.kq_filt[~EVFILT_VNODE].kf_data;
	struct vn_watch* w = &d->w[0];
	char events[4096];

	append("file", 1);
	unlink("file");
	(void) !read(d->ifd, events, sizeof(events)); /* the kernel's queue is empty: what comes now is this test's */
	w->self = IN_MODIFY;
	vn_raise(w);
	expect("the write", reported(fd), NOTE_WRITE | NOTE_EXTEND);
	w->lost = true;
	vn_raise(w);
	expect("the name that got lost", reported(fd) & (NOTE_DELETE | NOTE_LINK), NOTE_DELETE | NOTE_LINK);
	w->lost = true;
	vn_raise(w);
	expect("the next loss", reported(fd), 0);
}
/* bsd/vfs/kpi_vfs.c, VNOP_REMOVE(): NOTE_DELETE | NOTE_LINK, whatever other names the file has */
static void names(void)
{
	append("one", 1);
	const int fd = watch("one", ALL);
	link("one", "two");
	expect("a second name", reported(fd) & ~NOTE_ATTRIB, NOTE_LINK);
	unlink("one");
	expect("one of two names goes", reported(fd) & ~NOTE_ATTRIB, NOTE_DELETE | NOTE_LINK);
	append("two", 1);
	expect("a write afterwards", reported(fd), NOTE_WRITE | NOTE_EXTEND);
	const int out = open("two", O_WRONLY | O_APPEND);
	unlink("two");
	expect("the last name goes", reported(fd) & ~NOTE_ATTRIB, NOTE_DELETE | NOTE_LINK);
	(void) !write(out, "x", 1);
	expect("a write to a file without a name", reported(fd), NOTE_WRITE | NOTE_EXTEND);
}
'''

MAIN = r'''
int main(int argc, char** argv)
{
	struct filter* filt = &the_kq.kq_filt[~EVFILT_VNODE];

	alarm(15);
	pthread_once(&epevt_once, tls_setup);
	tracing_mutex_init(&the_kq.kq_mtx, NULL);
	the_kq.kq_id = epoll_create1(0);
	the_kq.kq_mp_wakefd = -1;
	the_kq.kq_ref = 1;
	*filt = evfilt_vnode;
	filt->kf_kqueue = &the_kq;
	pthread_rwlock_init(&filt->kf_knote_mtx, NULL);
	if (chdir(argv[1]) != 0)
		return 2;
#define CASE(name) if (strcmp(argv[2], #name) == 0) { name(); return failed; }
	CASES
	return 2;
}
'''


class VnodeWatches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        for name, text in {**HEADERS, 'darling/emulation/common/base.h': 'int __linux_syscall(int, long, long, long, long, long, long);\n'}.items():
            path = tmp / 'include' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        platform = (ROOT / 'src/linux/platform.c').read_text()
        kqueue = (ROOT / 'src/common/kqueue.c').read_text()
        cases = ' '.join(f'CASE({name})' for name in re.findall(r'^static void (\w+)\(void\)$', HARNESS, re.M))
        (tmp / 'test.c').write_text('\n'.join([
            BEFORE, SYSCALL,
            *(f'#include "{ROOT}/{f}"' for f in ('src/common/knote.c', 'src/common/kevent.c', 'src/linux/machport.c', 'src/linux/vnode.c')),
            part(platform, 'static pthread_key_t epevt_key;', 'const struct kqueue_vtable'),
            part(platform, 'static void tls_setup(void)', 'int\nlinux_kqueue_init('),
            part(platform, 'static int\nlinux_kevent_wait_hires(', 'int\nlinux_eventfd_init('),
            part(kqueue, 'void kqueue_cleanup(', '\n}\n') + '\n}\n',
            HARNESS, f'#define CASES {cases}', MAIN]))
        cls.binary = tmp / 'test'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu99', '-O1', '-g', '-w', '-fsanitize=address,undefined', '-D_GNU_SOURCE', '-DNDEBUG',
                        '-DDARLING=1', '-DHAVE_SYS_EVENTFD_H=1', '-Dkevent=kevent_impl', '-Dkevent64=kevent64_impl', '-I', str(tmp / 'include'),
                        '-I', str(ROOT / 'include'), '-o', str(cls.binary), str(tmp / 'test.c'), '-lpthread'], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, case):
        # (not every file system counts a directory's links; tmpfs does)
        with tempfile.TemporaryDirectory(dir='/dev/shm' if os.path.isdir('/dev/shm') else None) as files:
            run = subprocess.run([str(self.binary), files, case], capture_output=True, text=True, timeout=20,
                                 env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0'))
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr[-3000:])

    def test_what_a_watch_reports(self):
        self.check('events')

    def test_the_instance(self):
        self.check('instance')

    def test_a_file_in_a_watched_directory(self):
        self.check('directory')

    def test_more_events_than_the_kernel_keeps(self):
        self.check('overflow')

    def test_a_lost_event_behind_one_that_came(self):
        self.check('overtaken')

    def test_deleted_names(self):
        self.check('names')


if __name__ == '__main__':
    unittest.main()
