/*
 * Firmware network agent for the Xteink X4 Pro emulator's x4pro-net NIC.
 *
 * Built freestanding and appended to the Licorice app image's IROM segment.
 * The emulator tool netpatch.py installs a small hook at ctx.net:request so
 * this agent creates an lwIP Ethernet netif (static 10.0.2.15/24 via slirp)
 * the first time an app asks for the network.
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef int s32;

#define DEV ((volatile u32 *)0x600CE000u)
#define REG_ID 0
#define REG_CTRL 1
#define REG_STATUS 2
#define REG_RX_LEN 3
#define REG_RX_DATA 4
#define REG_RX_DROP 5
#define REG_TX_LEN 6
#define REG_TX_DATA 7
#define REG_MAC_LO 8
#define REG_MAC_HI 9

#define NET_ID 0x584E4554u
#define CTRL_UP 1u
#define CTRL_SCHED 0x100u
#define STATUS_RX_READY 1u

#define PBUF_RAW 0u
#define PBUF_RAM 0x280u

#define FAR_CALL(addr, type) \
    ({ void *fg_ = (void *)(u32)(addr); \
       __asm__ volatile("" : "+r"(fg_)); \
       ((type)fg_); })

static void *fw_calloc(u32 n, u32 size)
{
    return FAR_CALL(0x4232d688u, void *(*)(u32, u32))(n, size);
}

static void fw_netif_set_default(void *netif)
{
    FAR_CALL(0x42339014u, void (*)(void *))(netif);
}

static void fw_netif_set_up(void *netif)
{
    FAR_CALL(0x423393d0u, void (*)(void *))(netif);
}

static void fw_netif_set_link_up(void *netif)
{
    FAR_CALL(0x423394a0u, void (*)(void *))(netif);
}

static void fw_tcpip_init(void)
{
    FAR_CALL(0x42337d64u, void (*)(void *, void *))((void *)0, (void *)0);
}

static void fw_tcpip_callback(void (*fn)(void *), void *arg)
{
    FAR_CALL(0x42337c30u, void (*)(void (*)(void *), void *))(fn, arg);
}

static void fw_sys_timeout(u32 msecs, void (*fn)(void *), void *arg)
{
    FAR_CALL(0x4233e100u, void (*)(u32, void (*)(void *), void *))(msecs, fn,
                                                                     arg);
}

static void *fw_pbuf_alloc(u32 layer, u16 len, u32 type)
{
    return FAR_CALL(0x42339730u, void *(*)(u32, u16, u32))(layer, len, type);
}

static s32 fw_ethernet_input(void *p, void *netif)
{
    return FAR_CALL(0x42341440u, s32 (*)(void *, void *))(p, netif);
}

static void store32(u8 *p, u32 v)
{
    p[0] = (u8)v;
    p[1] = (u8)(v >> 8);
    p[2] = (u8)(v >> 16);
    p[3] = (u8)(v >> 24);
}

static u16 pbuf_len(const void *p)
{
    const u8 *b = p;
    return (u16)(b[10] | (b[11] << 8));
}

static void *pbuf_next(const void *p)
{
    return *(void *const *)p;
}

static u8 *pbuf_payload(const void *p)
{
    return *(u8 *const *)((const u8 *)p + 4);
}

static s32 agent_linkoutput(void *netif, void *p)
{
    volatile u32 *dev = DEV;
    void *q;
    u32 total = 0;
    u32 word = 0;
    u32 nbits = 0;
    u16 len;
    u16 i;
    const u8 *src;

    (void)netif;
    for (q = p; q; q = pbuf_next(q)) {
        total += pbuf_len(q);
    }
    if (total == 0 || total > 2048) {
        return 0;
    }
    dev[REG_TX_LEN] = total;
    for (q = p; q; q = pbuf_next(q)) {
        len = pbuf_len(q);
        src = pbuf_payload(q);
        for (i = 0; i < len; i++) {
            word |= (u32)src[i] << (8 * nbits);
            nbits++;
            if (nbits == 4) {
                dev[REG_TX_DATA] = word;
                word = 0;
                nbits = 0;
            }
        }
    }
    if (nbits) {
        dev[REG_TX_DATA] = word;
    }
    return 0;
}

static s32 agent_netif_init(void *netif)
{
    volatile u32 *dev = DEV;
    u8 *n = netif;
    u32 lo = dev[REG_MAC_LO];
    u32 hi = dev[REG_MAC_HI];

    store32(n + 0x32, lo);
    n[0x36] = (u8)hi;
    n[0x37] = (u8)(hi >> 8);
    n[0x38] = 6;
    n[0x39] = 0x02 | 0x08 | 0x10;
    n[0x30] = (u8)(1500 & 0xff);
    n[0x31] = (u8)(1500 >> 8);
    n[0x3a] = 'e';
    n[0x3b] = 'n';
    *(void **)(n + 0x14) = (void *)0x423402c4u;
    *(void **)(n + 0x18) = (void *)agent_linkoutput;
    return 0;
}

static void agent_rx_poll(void *arg);

static void agent_start_poll(void *arg)
{
    fw_sys_timeout(2, agent_rx_poll, arg);
}

static void agent_rx_poll(void *arg)
{
    void *netif = arg;
    volatile u32 *dev = DEV;
    int budget = 32;

    while (budget-- > 0 && (dev[REG_STATUS] & STATUS_RX_READY)) {
        u32 len = dev[REG_RX_LEN];
        void *p;
        u8 *payload;
        u32 pos = 0;

        if (len == 0 || len > 2048) {
            dev[REG_RX_DROP] = 1;
            continue;
        }
        p = fw_pbuf_alloc(PBUF_RAW, (u16)len, PBUF_RAM);
        if (!p) {
            dev[REG_RX_DROP] = 1;
            continue;
        }
        payload = pbuf_payload(p);
        while (pos < len) {
            u32 w = dev[REG_RX_DATA];
            u32 rem = len - pos;
            u32 n = rem < 4 ? rem : 4;
            u32 i;
            for (i = 0; i < n; i++) {
                payload[pos + i] = (u8)(w >> (8 * i));
            }
            pos += 4;
        }
        fw_ethernet_input(p, netif);
    }
    fw_sys_timeout(2, agent_rx_poll, arg);
}

static void agent_init_netif(void)
{
    volatile u32 *dev = DEV;
    u8 *netif;
    u32 ip = 0x0f02000au;
    u32 mask = 0x00ffffffu;
    u32 gw = 0x0202000au;
    void *r;

    netif = (u8 *)fw_calloc(1, 0x100);
    if (!netif) {
        return;
    }
    if (*(volatile void **)0x3c6fd0e4u == (void *)0) {
        fw_tcpip_init();
    }

    r = FAR_CALL(0x423392c4u,
                 void *(*)(void *, void *, void *, void *, void *, void *,
                           void *))(netif, &ip, &mask, &gw, (void *)0,
                                     (void *)agent_netif_init,
                                     (void *)0x42337c14u);
    if (!r) {
        return;
    }
    fw_netif_set_default(netif);
    fw_netif_set_up(netif);
    fw_netif_set_link_up(netif);

    *(volatile u32 *)0x3c6fd118u = 0x0302000au;
    *(volatile u8 *)0x3fc9cdefu = 1;
    *(volatile u8 *)0x3c6efa34u = (u8)(*(volatile u8 *)0x3c6efa34u | 0x10);
    dev[REG_CTRL] = (dev[REG_CTRL] & ~CTRL_SCHED) | CTRL_UP;
    fw_tcpip_callback(agent_start_poll, netif);
}

__attribute__((used, section(".rodata.agent_marker")))
static const char agent_marker[] = "X4PRO-NET-AGENT-1";

void agent_hook_c(void)
{
    volatile u32 *dev = DEV;

    if (dev[REG_ID] != NET_ID) {
        return;
    }
    if (dev[REG_CTRL] & (CTRL_UP | CTRL_SCHED)) {
        return;
    }
    dev[REG_CTRL] = dev[REG_CTRL] | CTRL_SCHED;
    agent_init_netif();
}
