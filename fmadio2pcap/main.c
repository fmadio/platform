//-------------------------------------------------------------------------------------------------------------------
//
// Copyright (c) 2021-2022, fmad engineering group
//
// LICENSE: refer to https://github.com/fmadio/platform/blob/main/LICENSE.md
//
// minimial FMADIO Packet ring buffer to a standard PCAP, outputing the pcap on STDOUT 
// using a zeroo copy via IOV 
//
//-------------------------------------------------------------------------------------------------------------------

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sched.h>
#include <time.h>

#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/uio.h>

#include "include/fmadio_packet.h"

//------------------------------------------------------------------------------

static bool					s_IsRING	= false;			// shm ring format
static u8*					s_RINGPath	= NULL;				// path to shm file
static int					s_RINGfd;						// ring file handle
static fFMADRingHeader_t*	s_RING		= NULL;  			// mapping
static bool					s_NoSleep	= false;			// by default dont use the busy/poll
static bool					s_Verbose	= false;			// enable rate reporting

static u32					s_BatchMax	= 512;				// maximum batch size which is IOV_MAX/2
//------------------------------------------------------------------------------
static void help(void)
{
	fprintf(stderr, "fmadio2pcap <options>\n");
	fprintf(stderr, "\n");
	fprintf(stderr, "Converts FMADIO Ring buffer to a PCAP outputing the pcap on STDOUT\n");
	fprintf(stderr, "\n");
	fprintf(stderr, "Example: (writes nanosecond pcap to local file system)\n");
	fprintf(stderr, "\n");
	fprintf(stderr, "fmadio2pcap -i /opt/fmadio/queue/lxc_ring0 > test.pcap\n");
	fprintf(stderr, "\n");
	fprintf(stderr, "Options:>\n");
	fprintf(stderr, "   -i <path to fmadio ring file>    : location of fmad ring file\n");
	fprintf(stderr, "   --cpu <cpu number>               : pin the process on the specified CPU\n");
	fprintf(stderr, "   --no-sleep                       : tight busy poll loop, never yield\n");
	fprintf(stderr, "   -v                               : verbose, report rate every second\n");
	fprintf(stderr, "\n");
}

//------------------------------------------------------------------------------
// signal handler for clean exit
volatile sig_atomic_t s_Exit 		= false;
static void signal_handler(int sig)
{
	fprintf(stderr, "ctrl-c\n");
	s_Exit  = true;
}

//------------------------------------------------------------------------------

static void write_all(int fd, void* Buf, size_t Len)
{
	u8* p = (u8*)Buf;
	while (Len > 0)
	{
		ssize_t w = write(fd, p, Len);
		if (w < 0)
		{
			if (errno == EINTR) continue;
			s_Exit = true;
			return;
		}
		p += w;
		Len -= w;
	}
}

static void writev_all(int fd, struct iovec* IOV, int Cnt, size_t Total)
{
	size_t Done = 0;
	while (Cnt > 0)
	{
		ssize_t w = writev(fd, IOV, Cnt);
		if (w < 0)
		{
			if (errno == EINTR) continue;
			s_Exit = true;
			return;
		}
		Done += w;
		if (Done >= Total) return;

		// partial write: skip fully written iovecs
		size_t Skip = (size_t)w;
		int i = 0;
		while (i < Cnt && Skip >= IOV[i].iov_len)
		{
			Skip -= IOV[i].iov_len;
			i++;
		}
		if (i < Cnt)
		{
			IOV[i].iov_base = (u8*)IOV[i].iov_base + Skip;
			IOV[i].iov_len -= Skip;
		}
		IOV += i;
		Cnt -= i;
	}
}

//------------------------------------------------------------------------------

int main(int argc, char* argv[])
{
	fprintf(stderr, "fmadio2pcap\n");

	int CPU = -1;
	for (int i=0; i < argc; i++)
	{
		// location of shm ring file
		if (strcmp(argv[i], "-i") == 0)
		{
			s_IsRING		= true;
			s_RINGPath 		= argv[i+1];
			fprintf(stderr, "FMAD Ring [%s]\n", s_RINGPath);
		}

		// pin on a specific CPU
		if (strcmp(argv[i], "--cpu") == 0)
		{
			fprintf(stderr, "setting cpu affinity\n");
			if (argv[i+1] != NULL)
			{
				CPU = atoi( argv[i+1] );
			}
			else
			{
				fprintf(stderr, "invalid cpu setting\n");
				return 0;
			}
		}
		if (strcmp(argv[i], "--no-sleep") == 0)
		{
			s_NoSleep = true;
		}
		if (strcmp(argv[i], "-v") == 0)
		{
			s_Verbose = true;
		}

		if (strcmp(argv[i], "--help") == 0)
		{
			help();
			return 0;
		}
	}

	if (!s_IsRING)
	{
		fprintf(stderr, "specify ring interface with -i <path to ring file>\n");
		return 0;
	}

	if (CPU != -1)
	{
		cpu_set_t  mask;

		CPU_ZERO(&mask);
		CPU_SET(CPU, &mask);
		sched_setaffinity(0, sizeof(mask), &mask);
	}

	//map the ring file
	if (FMADPacket_OpenRx(&s_RINGfd, &s_RING, true, s_RINGPath) < 0)
	{
		fprintf(stderr, "failed to open FMAD Ring [%s]\n", s_RINGPath);
		return 0;
	}

	// signal handlers
	signal(SIGINT,  signal_handler);
	signal(SIGHUP,  signal_handler);
	signal(SIGPIPE, signal_handler);

	// write pcap header
	PCAPHeader_t Header;
	Header.Magic 		= PCAPHEADER_MAGIC_NANO;
	Header.Major 		= PCAPHEADER_MAJOR;
	Header.Minor 		= PCAPHEADER_MINOR;
	Header.TimeZone 	= 0;
	Header.SigFlag 		= 0;
	Header.SnapLen 		= 0xffff;
	Header.Link 		= PCAPHEADER_LINK_ETHERNET;
	write_all(STDOUT_FILENO, &Header, sizeof(Header));

	// staging resources
	//   IOV[n*2]   = pcap record header, built in a local array
	//   IOV[n*2+1] = packet payload, pointing directly into the ring (zero copy)
	// one writev() pushes the whole batch of up to 512 packets (IOV_MAX / 2)
	PCAPPacket_t* 	HdrBuf = (PCAPPacket_t*)malloc( sizeof(PCAPPacket_t) * s_BatchMax );
	struct iovec* 	IOV    = (struct iovec*)malloc( sizeof(struct iovec) * s_BatchMax * 2 );
	fFMADRingPacket_t** Pkts = (fFMADRingPacket_t**)malloc( sizeof(fFMADRingPacket_t*) * s_BatchMax );
	assert(HdrBuf && IOV && Pkts);

	u64 TotalPkt 		= 0;
	u64 TotalByte 		= 0;
	u64 TotalPktFCS		= 0;			// total number of packets with FCS errors

	u64 TotalPktLast 	= 0;
	u64 TotalByteLast 	= 0;
	double LastRateT 	= 0;
	double TimeStart	= 0;			// anchor for average rate reporting

	// local view of the read pointer (we are the only writer)
	s64 Get = s_RING->Get;

	while (!s_Exit)
	{
		// fetch a batch of packets from the ring (zero copy, prefetching, EOF aware)
		bool IsEOF = false;
		u32 PktCnt = FMADPacket_RecvBatchV1(s_RING, &Get, Pkts, s_BatchMax, &IsEOF);
		if (PktCnt > 0)
		{
			// format the batch into pcap records
			u64 	BatchByte 	= 0;
			size_t 	OutLen 		= 0;
			u64		LastTS		= 0;

			for (u32 i=0; i < PktCnt; i++)
			{
				fFMADRingPacket_t* FP = Pkts[i];

				if (FP->Flag & FMADRING_FLAG_FCSERR) TotalPktFCS++;

				// convert 64b epoch into sec/subsec for pcap
				u64 TS 	= FP->TS;
				u32 Sec = TS / 1000000000ULL;
				u32 NSec= TS - (u64)Sec * 1000000000ULL;
				LastTS	= TS;

				// zero copy : the payload iovec points directly into the ring
				PCAPPacket_t* H 	= &HdrBuf[i];
				H->Sec 				= Sec;
				H->NSec 			= NSec;
				H->LengthCapture	= FP->LengthCapture;
				H->LengthWire 		= FP->LengthWire;

				//
				// insert per packet processing logic here
				//

				// in this example we just writing PCAP packet to stdout
				IOV[i*2  ].iov_base	= H;
				IOV[i*2  ].iov_len  = sizeof(PCAPPacket_t);
				IOV[i*2+1].iov_base = FP->Payload;
				IOV[i*2+1].iov_len  = FP->LengthCapture;

				// next packet
				OutLen 				+= sizeof(PCAPPacket_t) + FP->LengthCapture;
				BatchByte 			+= FP->LengthCapture;
			}

			// push the whole batch out with a single writev (payload is consumed here,
			// before Get is published, so the producer can never overwrite unread data)
			writev_all(STDOUT_FILENO, IOV, PktCnt*2, OutLen);

			TotalPkt 	+= PktCnt;
			TotalByte 	+= BatchByte;

			// publish the read pointer once per batch
			FMADPacket_BatchCommitV1(s_RING, Get, BatchByte, LastTS);
		}

		// end of stream
		if (IsEOF) break;

		// ring empty : adaptive spin (packets arrive in ~100s of ns under load, a spin
		// catches them immediately, fall back to yield when actually idle)
		if (PktCnt == 0)
		{
			u32 Spin = 0;
			while (!s_Exit)
			{
				__asm__ volatile("pause" ::: "memory");
				if (s_RING->Put != Get) break;
				if (Spin++ > 1000 && !s_NoSleep)
				{
					usleep(0);
					break;
				}
			}
		}


		// periodic rate reporting (verbose only)
		if (s_Verbose)
		{
			struct timespec ts;
			clock_gettime(CLOCK_MONOTONIC, &ts);
			double T = ts.tv_sec + ts.tv_nsec*1e-9;
			if (TimeStart == 0){ TimeStart = T; LastRateT = T; }
			if (T - LastRateT >= 1.0)
			{
				double dT = T - LastRateT;
				fprintf(stderr, "Rate: %8.2f Mpps %8.2f Gbps (TotalPkt:%lli TotalByte:%lli)\n",
					(TotalPkt - TotalPktLast)/dT/1e6, (TotalByte - TotalByteLast)*8.0/dT/1e9, TotalPkt, TotalByte);
				LastRateT = T; TotalPktLast = TotalPkt; TotalByteLast = TotalByte;
			}
		}
	}

	// summary stats
	fprintf(stderr, "TotalPkt: %lli TotalByte:%lli TotalFCSError:%lli\n", TotalPkt, TotalByte, TotalPktFCS);
	if (s_Verbose && TimeStart > 0)
	{
		struct timespec ts;
		clock_gettime(CLOCK_MONOTONIC, &ts);
		double dT = (ts.tv_sec + ts.tv_nsec*1e-9) - TimeStart;
		if (dT > 0)
		{
			fprintf(stderr, "Avg: %8.2f Mpps %8.2f Gbps over %.1f sec\n", TotalPkt/dT/1e6, TotalByte*8.0/dT/1e9, dT);
		}
	}

	return 0;
}
