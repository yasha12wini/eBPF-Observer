#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>


#define EVENT_SYSCALL_ENTER 1
#define EVENT_SYSCALL_EXIT 2
#define EVENT_SCHED_SWITCH 3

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


/* Ring buffer for sending events to userspace */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

//hash maps for latency tracking
/*struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} pid_filter SEC(".maps");
*/

struct start_data {
    __u64 ts;
    __u32 syscall_id;
    
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct start_data);
} start SEC(".maps");


SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter_handler(struct trace_event_raw_sys_enter *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;
    __u32 tid = (__u32)id;

    //__u32 key = 0;
    //__u32 *target_pid = bpf_map_lookup_elem(&pid_filter, &key);
    
   // if (!target_pid)
     //   return 0;

    //if (pid != *target_pid)
      //  return 0;

    __u64 ts = bpf_ktime_get_ns();

    struct start_data data ={};
    data.ts=ts;
    data.syscall_id=ctx->id;

    bpf_map_update_elem(&start,&tid,&data,BPF_ANY);

    struct event *e =
        bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->ts = ts;
    e->type = EVENT_SYSCALL_ENTER;
    e->pid = pid;
    e->tid = tid;
    e->syscall_enter.id=ctx->id;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

//monitoring exit 

SEC("tracepoint/raw_syscalls/sys_exit")
//this is the function which wil be attached to the exit tarcepoint inside the kernel
int sys_exit_handler(struct trace_event_raw_sys_exit *ctx){
    __u64 id = bpf_get_current_pid_tgid();// the current tgid and thread id
    __u32 pid = id >> 32; // the tgid is the pid upper 32 bits
    __u32 tid =(__u32)id;

    //__u32 key=0;
    //__u32 *target_pid=bpf_map_lookup_elem(&pid_filter,&key);
    

    //target_pid points to the memory location where the process pid is stored
    // the key is zero because there is only one entry in the map
    //if(!target_pid)
    //return 0;

    //if(pid != *target_pid){
      //  return 0;
    //}

    struct start_data *data;
    data=bpf_map_lookup_elem(&start,&tid);
    
    if(!data)
    return 0;
   
    __u64 duration = bpf_ktime_get_ns() - data->ts;
    __u32 syscall_id = data->syscall_id;

    bpf_map_delete_elem(&start,&tid);

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e),0);

    if(!e)
    return 0;

    e->ts = bpf_ktime_get_ns();
    e->type=EVENT_SYSCALL_EXIT;
    e->pid = pid;
    e->tid=tid;
    e->syscall_exit.id=syscall_id;
    e->syscall_exit.duration_ns=duration;

    bpf_ringbuf_submit(e,0);
    return 0;


}

SEC("tracepoint/sched/sched_switch")

int sched_switch_handler(struct trace_event_raw_sched_switch *ctx){
    __u32 prev_pid = ctx->prev_pid;
    __u32 next_pid=ctx->next_pid;

    //__u32 key=0;
    //__u32 *target_pid=bpf_map_lookup_elem(&pid_filter,&key);
    
   // if(!target_pid)
    //return 0;

    //if(prev_pid != *target_pid && next_pid != *target_pid)
    //return 0;

    struct event *e=bpf_ringbuf_reserve(&events,sizeof(*e),0);

    if(!e)
    return 0;

    e->ts = bpf_ktime_get_ns();
    e->type=EVENT_SCHED_SWITCH;
    e->pid=next_pid;
    e->tid=next_pid;
    e->sched.prev_pid=prev_pid;
    e->sched.next_pid=next_pid;

    bpf_ringbuf_submit(e,0);
    return 0;


}

char LICENSE[] SEC("license") = "GPL";