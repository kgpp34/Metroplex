#include <stdio.h>
#include "../c/include/rpc_event.h"

/* Independent C producer for the Go ABI decoder test. */
int main(void)
{
    struct rpc_event event = {
        .abi_version = 1, .size = sizeof(event), .timestamp_ns = 123456789,
        .executor_tid = 42, .task_id = 7, .client_id = 8, .xid = 0x12345678,
        .version = 3, .program_len = 3, .procedure_len = 4,
        .backlog_raw = 11, .rtt_raw = 22, .execute_raw = 33,
        .program = "nfs", .procedure = "READ",
    };
    return fwrite(&event, sizeof(event), 1, stdout) != 1;
}
