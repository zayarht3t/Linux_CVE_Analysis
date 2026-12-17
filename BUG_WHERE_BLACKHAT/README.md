# Linux io_uring Bundled Buffer Use-After-Free — Local Privilege Escalation

This repository documents my analysis and reproduction of a Linux `io_uring` `iovec` use-after-free on a self-built **Linux 7.2.0-rc3** kernel. I used bundled `SEND` requests, investigated the resulting heap corruption with GDB/GEF, and obtained a **root shell without manually modifying kernel memory in the final run**.

## Vulnerability

The issue is in `io_ring_buffers_peek()` (`io_uring/kbuf.c`). When a bundled operation needs more `iovec` entries, the kernel can allocate a new array. The vulnerable cleanup may free `arg->iovs` instead of the original array, leaving an `iovec` allocation accessible after it has been freed.

Simplified vulnerable code:

```c
struct iovec *org_iovs = arg->iovs;

if ((arg->mode & KBUF_MODE_EXPAND) &&
    nr_avail > nr_iovs && arg->max_len) {
    arg->iovs = kmalloc_objs(struct iovec, nr_avail);
    nr_iovs = nr_avail;
}

if (arg->mode & KBUF_MODE_FREE)
    kfree(arg->iovs);
```

The [upstream fix](https://github.com/torvalds/linux/commit/f1596ba3e6b390aa0fef8466afce44efecf39d8d) frees the replaced **original** array, and only if it was actually replaced:

```c
if (arg->iovs != org_iovs && (arg->mode & KBUF_MODE_FREE))
    kfree(org_iovs);
```

## Reproduction and Exploitation

My test creates a loopback TCP connection and registers an `io_uring` provided-buffer ring. It submits three bundled `SEND` operations using `IOSQE_BUFFER_SELECT` and `IORING_RECVSEND_BUNDLE`.

```c
io_uring_prep_send(sqe, client, NULL, 0, 0);
sqe->flags |= IOSQE_BUFFER_SELECT;
sqe->buf_group = BGID;
sqe->ioprio |= IORING_RECVSEND_BUNDLE;
```

## Kernel Structures and GDB Analysis

I inspected `struct buf_sel_arg`, `struct iovec`, and the reused `pipe_buffer` allocation to understand which fields were overwritten.

### `buf_sel_arg` and `iovec`

The relevant `buf_sel_arg` fields in `io_ring_buffers_peek()` are `iovs`, `nr_iovs`, `mode`, `max_len`, `out_len`, `buf_group`, and `partial_map`. One early GDB trace, *before the final three-buffer version*, showed:

```text
arg->nr_iovs   = 1
arg->mode      = 0x1  (KBUF_MODE_EXPAND)
arg->buf_group = 1
arg->out_len   = 0x21
arg->max_len   = 0x7fffffde
arg->partial_map = 0
```

On later calls, I also observed `mode = 0x3` (`KBUF_MODE_EXPAND | KBUF_MODE_FREE`). This matters because the vulnerable free acts on `arg->iovs`, which can be the cached array or its replacement. The relevant `iovec` structure is:

```c
struct iovec {
    void   *iov_base;
    size_t  iov_len;
};
```

Each entry occupies **16 bytes on x86-64**. The final debugging dump showed the kernel-side array holding userspace pointers and lengths, not the contents of my fake structure:

```text
arg->iovs:
0xffff888004a24000:  0x0000000000402800  0x0000000000000028
0xffff888004a24010:  0x0000000000402800  0x0000000000000028
```

Here, `0x402800` is `iov_base`; `0x28` is the 40-byte `iov_len`. Separately, examining `x/5gx 0x402800` displayed the **actual raw bytes** of the userspace structure. `iov_base` does not inline those bytes inside `arg->iovs`.

### Comparing `iovec` and `pipe_buffer`

When the freed allocation is reused, its bytes can be interpreted using a different structure layout:

| Byte offset | `struct iovec[]` interpretation | `struct pipe_buffer` interpretation |
| --- | --- | --- |
| `+0x00` | `iov[0].iov_base` | `page` |
| `+0x08` | `iov[0].iov_len` | `offset` and `len` (32 bits each) |
| `+0x10` | `iov[1].iov_base` | `ops` |
| `+0x18` | `iov[1].iov_len` | `flags` plus padding |
| `+0x20` | `iov[2].iov_base` | `private` |

On my test build, the relevant kernel structure is:

```c
struct pipe_buffer {
    struct page *page;
    unsigned int offset;
    unsigned int len;
    const struct pipe_buf_operations *ops;
    unsigned int flags;
    unsigned long private;
};
```

It occupies **0x28 (40) bytes**, with `ops` at `+0x10`. The `ops` pointer refers to a `pipe_buf_operations` table, whose `release` callback is at **`+0x08`**, not to executable code directly.

```text
pipe_buffer.ops --> pipe_buf_operations
                      +0x00 confirm
                      +0x08 release
                      +0x10 try_steal
                      +0x18 get
```

In early `seq_operations` experiments, `RIP = 0xa` matched an `iov_len` of 10. Later, the pipe cleanup path produced `RIP = 0x4343434343434343` (ASCII `C` bytes), `RIP = 0` (NULL callback), and `RAX = 0x28` / `CR2 = 0x30` in `free_pipe_info()` (an `iov_len`-like value used as `ops`). These were **different runs**, not one simultaneous memory state.

The important problem was **object layout**: a reclaimed `iovec` allocation could be interpreted as a `pipe_buffer` array, but multiple pipe-buffer slots caused cleanup to encounter invalid callback pointers.

### Resolving the pipe-buffer layout

In the final version, I reduced each bundled operation to **three `iovec` entries** and resized the pipe capacity to **one 4 KiB page**.

| Kernel allocation | Size on x86-64 | Slab cache |
| --- | ---: | --- |
| `iovec[3]` | 3 × 16 = 48 bytes | `kmalloc-64` |
| One `pipe_buffer` | 1 × 40 = 40 bytes | `kmalloc-64` |
| Earlier `iovec[40]` experiment | 40 × 16 = 640 bytes | `kmalloc-1k` (not `kmalloc-64`) |
| Earlier default pipe (16 slots in this lab) | 16 × 40 = 640 bytes | `kmalloc-1k` (not `kmalloc-64`) |

The pipe capacity change (`F_SETPIPE_SZ` to `0x1000`) produced a one-slot pipe ring in this environment. Both allocations then fit `kmalloc-64`. This avoided the extra `pipe_buffer` entries encountered during the earlier cleanup faults and made the allocation sizes compatible. Sharing a slab size class made reuse possible; it did not, by itself, guarantee an overlap.

The final program uses **three SEND rounds with three buffers per round**, not the earlier 40-buffer experiments. The final supplied buffer is a 40-byte binary structure, while the prior rounds use short test strings. The overlap allows the reclaimed kernel memory to be interpreted using the `pipe_buffer` layout. I used GDB to trace the `pipe_buf_operations` callback path and verify which addresses were being treated as pointers versus raw data.

The observed cleanup path was:

```text
close(pipe_fd)
  -> pipe_release()
     -> free_pipe_info()
        -> pipe_buf_release()
           -> ops->release(...)
```

My earlier GDB-assisted run reached root but still required manual memory changes. After fixing the pipe-buffer placement, the final run reached the root shell without those changes.

## Result

Tested on **Linux 7.2.0-rc3** in an isolated QEMU lab:

```text
[+] win!

BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3.1) built-in shell (ash)
/tmp # id
uid=0 gid=0
```

![PoC demonstration](poc.gif)

A separate test later encountered an out-of-memory condition after reaching root, with unusually high `kmalloc-64` usage. That did not affect the confirmed root-shell result shown above.

## References

- [Upstream Linux fix — `f1596ba3e6b390aa0fef8466afce44efecf39d8d`](https://github.com/torvalds/linux/commit/f1596ba3e6b390aa0fef8466afce44efecf39d8d)
- [Related public analysis and exploit by stack1245](https://github.com/stack1245/BlackHat-MEA-Qualification-CTF-2026/tree/main/pwn/Bug%20Where) — credit for the referenced research; the bundled-SEND experiments and debugging described here are my own.

*All testing was performed in a local research VM with a deliberately vulnerable kernel build.*
