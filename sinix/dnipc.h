/*
 * dnipc.h - local interface between dnhost and DECnet client programs
 * (dnlogin, later DAP/NML tools) on SINIX.
 *
 * dnhost is the only process holding the NSP state, so clients ask it for
 * logical links through a UNIX domain socket: one socket connection = one
 * DECnet logical link. Works before IP is up (dnhost starts at S20).
 *
 * Frame: 2 bytes payload length (little endian), 1 byte type, payload.
 *
 *  client -> dnhost
 *    CONNECT  node(2) objnum(1) objname\0 user\0 password\0 account\0
 *             srcname\0 datalen(1) data   (objnum 0 = by objname)
 *    DATA     one NSP message (only after CONFIRM)
 *    DISC     disconnect the link (closing the socket does the same)
 *  dnhost -> client
 *    CONFIRM  link is up; payload = the remote's connect data
 *    DATA     one NSP message from the remote
 *    GONE     link refused or ended; payload = reason(2); socket closes
 *
 *  MOP (instead of a link, for dnmop):
 *    MOPTAP   client -> dnhost, no payload: this connection now receives
 *             MOP frames (SYSTEM ID, COUNTERS, loopback replies)
 *    MOPSEND  client -> dnhost: type(2) dst(6) frame - only REQUEST ID,
 *             REQUEST COUNTERS and loopback frames are sent
 *    MOPRECV  dnhost -> client: type(2) src(6) dst(6) frame
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef DNIPC_H
#define DNIPC_H

#define DNIPC_PATH    "/var/decnet/dnhost.sock"
#define DNIPC_MAXMSG  4096          /* largest payload */

#define DNIPC_CONNECT 1
#define DNIPC_DATA    2
#define DNIPC_DISC    3
#define DNIPC_CONFIRM 4
#define DNIPC_GONE    5
#define DNIPC_MOPTAP  6
#define DNIPC_MOPSEND 7
#define DNIPC_MOPRECV 8

#endif
