#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <sys/resource.h>
#include <sys/syscall.h>


#define EVENT_SYSCALL_ENTER 1
#define EVENT_SYSCALL_EXIT 2
#define EVENT_SCHED_SWITCH 3


#define LATENCY_NS 1000000ULL
#define MAX_EVENTS 100000

                
static volatile sig_atomic_t exiting = 0;
static __u64 last_sched_out_ts=0;

static void sig_handler(int sig)
{
    exiting = 1;
}

static void bump_memlock_rlimit(void)
{
    struct rlimit r = {RLIM_INFINITY, RLIM_INFINITY};
    setrlimit(RLIMIT_MEMLOCK, &r);
}

// ring buffer can store multiple events
struct event {
    __u64 ts;
    __u32 type;
    __u32 pid;
    __u32 tid;

    union {
        struct {
            __u32 id;
        }syscall_enter;

        struct{
            __u32 id;
            __u64 duration_ns;
        } syscall_exit;

        struct {
            __u32 prev_pid;
            __u32 next_pid;
        }sched;

        
    };
};

struct event events_buffer[MAX_EVENTS];
static int event_count=0;


const char *syscall_name(unsigned int id){
    switch(id) {
        case 0: return "read";
        case 1: return "write";
        case 2: return "open";
        case 3: return "close";
        case 13: return "rt_sigaction";
        case 14: return "rt_sigprocmask";
        case 15: return "rt_sigreturn";
        case 56: return "clone";
        case 61: return "wait4";
        default: return "unknown";

    }
}

//storing the events in a buffer
static int handle_event(void *ctx, void *data, size_t len)
{
    if(event_count < MAX_EVENTS){
        events_buffer[event_count++]=*(struct event *)data;
    }
    return 0;
}

void print_event(struct event *e){
    switch(e->type){

        case EVENT_SYSCALL_ENTER:
        /* prints only the syscall id
        printf("[ENTER ] PID %u TID %u SYSCALL %u at %llu\n",
           e->pid, e->tid, e->syscall_enter.id, e->ts);
           break;*/
        //making it print the names of syscall id
        printf("[ENTER] %s Syscall Id (%u) \n ",syscall_name(e->syscall_enter.id),e->syscall_enter.id);
          break;

        case EVENT_SYSCALL_EXIT:
        /*printf("[EXIT ] PID %u TID %u SYSCALL %u duration %llu ns\n",
           e->pid, e->tid, e->syscall_exit.id, e->syscall_exit.duration_ns);
           break;
           */
        printf("[EXIT] %s Syscall Id (%u) \n ",syscall_name(e->syscall_exit.id),e->syscall_exit.id);
          break;
        case EVENT_SCHED_SWITCH:
        printf("[SCHED ] prev %u -> next %u at %llu \n",
           e->sched.prev_pid, e->sched.next_pid, e->ts);

           if(e->sched.prev_pid == e->pid){
               last_sched_out_ts=e->ts;
           }

           if(e->sched.next_pid == e->pid){
                if(last_sched_out_ts != 0){
                    __u64 stall = e->ts - last_sched_out_ts;

                    if(stall > LATENCY_NS){
                        printf("[STALL] PID %u was stalled for %llu ns \n",e->pid,stall);

                    }
                    last_sched_out_ts=0;
                }
           }
           break;
        
           default:
           printf("Unknown event\n");
        }
    
        //latency measurement
        if(e->syscall_exit.duration_ns > LATENCY_NS){
            printf("[SLOW ] %s, took %llu ns\n",syscall_name(e->syscall_exit.id), e->syscall_exit.duration_ns);
        }

}
// comoaring the events
int cmp_events(const void *a, const void *b){
    const struct event *ea = a;
    const struct event *eb = b;

    if(eb->ts > ea->ts ){
        return -1;
    }else if(eb->ts < ea->ts ){
        return 1;
    }
    return 0;

}
int main(int argc, char **argv)
{
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_map *map = NULL;
    struct ring_buffer *rb = NULL;
    int err;

   /* if (argc < 2) {
        printf("Usage: %s <PID>\n", argv[0]);
        return 1;
    }*/

    //__u32 target_pid = atoi(argv[1]);

    bump_memlock_rlimit();

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    /* OPEN */
    obj = bpf_object__open_file("ebpf/sys_sched.bpf.o", NULL);
    if (!obj) {
        printf("Failed to open BPF object\n");
        return 1;
    }

    /* LOAD */
    err = bpf_object__load(obj);
    if (err) {
        printf("Failed to load BPF object: %d\n", err);
        return 1;
    }

    /* SET PID FILTER MAP */
    /*struct bpf_map *pid_map =
        bpf_object__find_map_by_name(obj, "pid_filter");

    if (!pid_map) {
        printf("pid_filter map not found!\n");
        return 1;
    }*/

   /* __u32 f = 0;

    if (bpf_map__update_elem(pid_map,
                             &key, sizeof(key),
                             &target_pid, sizeof(target_pid),
                             0) < 0) {
        printf("Failed to update pid map\n");
        return 1;
    }*/

    struct bpf_link *link_enter = NULL;
    struct bpf_link *link_exit=NULL;
    struct bpf_link *link_sched=NULL;
    struct bpf_link *link_tcp_send = NULL;
    struct bpf_link *link_tcp_recv=NULL;


    //attaching the programs to the tracepoints

    prog=bpf_object__find_program_by_name(obj,"sys_enter_handler");
    if(!prog){
         printf("sys_enter_handler not found\n");
         return 1;
    }
    link_enter=bpf_program__attach_tracepoint(prog,"raw_syscalls","sys_enter");

    prog=bpf_object__find_program_by_name(obj,"sys_exit_handler");
    if(!prog){
         printf("sys_exit_handler not found\n");
         return 1;
    }
    link_exit=bpf_program__attach_tracepoint(prog,"raw_syscalls","sys_exit");
    
    prog=bpf_object__find_program_by_name(obj,"sched_switch_handler");
    if(!prog){
        printf("sched_handler not found\n");
        return 1;
    }
    link_sched=bpf_program__attach_tracepoint(prog,"sched","sched_switch");
    
    if (!link_enter || ! link_exit || ! link_sched ) {
        printf("Failed to attach one or more  tracepoints\n");
        return 1;
    }

    /* RING BUFFER SETUP */
    map = bpf_object__find_map_by_name(obj, "events");
    if (!map) {
        printf("Events map not found \n");
        return 1;
    }

    int map_fd = bpf_map__fd(map);

    rb = ring_buffer__new(map_fd,
                          handle_event,
                          NULL,
                          NULL);

    if (!rb) {
        printf("Failed to create ring buffer\n");
        return 1;
    }

    printf("Tracing syscalls for all PIDS... Press Ctrl+C to stop.\n");

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);
        if (err < 0 && errno != EINTR) {
            printf("Error polling ring buffer: %d\n", err);
            break;
        }
    }

    printf("SORTING THE EVENTS \n");
    qsort(events_buffer,event_count,sizeof(struct event),cmp_events);

    for (int i=0;i<event_count ; i++){
        print_event(&events_buffer[i]);
    }

    ring_buffer__free(rb);
    bpf_link__destroy(link_enter);
    bpf_link__destroy(link_exit);
    bpf_link__destroy(link_sched);
    bpf_object__close(obj);

    printf("Exiting cleanly.\n");
    return 0;
}