//------------------------------------------------------------------------------------------------------------------
//
// Copyright (c) 2021-2022, fmad engineering group 
//
// LICENSE: refer to https://github.com/fmadio/platform/blob/main/LICENSE.md
//
//-------------------------------------------------------------------------------------------------------------------

#ifndef  __FMADIO_PACKET_H__
#define  __FMADIO_PACKET_H__

// self contained : these were previously assumed to be included by the .c file
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <assert.h>
#include <sys/stat.h>
#include <sys/mman.h>

//---------------------------------------------------------------------------------------------

#ifndef __F_TYPES_H__

#ifndef __cplusplus

typedef unsigned char		bool;
#define false				0
#define true				1

#endif

typedef unsigned char		u8;
typedef char				s8;

typedef unsigned short		u16;
typedef short				s16;

typedef unsigned int 		u32;
typedef int					s32;

typedef unsigned long long	u64;
typedef long long			s64;


//---------------------------------------------------------------------------------------------

static inline volatile u64 rdtsc(void)
{
	u32 hi, lo;
	__asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi) );
	return (((u64)hi)<<32ULL) | (u64)lo;
}


static inline void sfence(void)
{
	__asm__ volatile("sfence");
}

static inline void mfence(void)
{
	__asm__ volatile("mfence");
}

static inline void lfence(void)
{
	__asm__ volatile("lfence");
}

// not great but dont need to calibrate or have any external dependencies
static inline u64 ns2tsc(u64 ns)
{
	return ns * 2;		// assume a 2Ghz cpu
}
static inline u64 tsc2ns(u64 tsc)
{
	return tsc / 2;		// assume a 2Ghz cpu
}


static void ndelay(u64 ns)
{
	u64 NextTS = rdtsc() + ns2tsc(ns);
	while (rdtsc() < NextTS)
	{
		__asm__ volatile("pause");
		__asm__ volatile("pause");
		__asm__ volatile("pause");
		__asm__ volatile("pause");
	}
}

#endif

//---------------------------------------------------------------------------------------------

#define FMADRING_VERSION		0x00000100			// ring version 
#define FMADRING_MAPSIZE		(16*1024*1024)		// total size of the map file. deliberately larger than the structure size
#define FMADRING_ENTRYSIZE		(10*1024)			// total size header and payload of each packet 
#define FMADRING_ENTRYCNT		(1*1024)			// max entries in the ring. active depth is set at runtime via FMADPacket_OpenTx

#define FMADRING_FLAG_EOF		(1<<0)				// end of file exit
#define FMADRING_FLAG_FCSERR	(1<<1)				// packet has an FCS error 

typedef struct fFMADRingPacket_t
{
	u64				TS;								// 64b nanosecond epoch	
	u16				LengthWire;						// packet length on the wire
	u16				LengthCapture;					// packet length capture 
	
	u8				Port;							// capture port 
	u8				Flag;							// various flags
	u8				pad1;
	u8				pad2;

	u64				StorageID;						// Storage ID

	u8				Payload[FMADRING_ENTRYSIZE];	// payload ensure each entry is 10KB

	u8				padAlign[2024];					// keep it 4KB page aligned	

} __attribute__((packed)) fFMADRingPacket_t;

typedef struct fFMADRingHeader_t
{
	u32				Version;						// FMADRing version
	u32				Size;							// size of entire structure 
	u32				SizePacket;						// size of a packet 

	u8				Path[128];						// path of ring
		
	u64				Depth;							// depth of the ring 
	u64				Mask;							// counter mask 

	u32				IsTxFlowControl;				// tx has flow control enabled 
	u64				TxTimeout;						// tx maximum timeout to wait

	u64				PendingB;						// number of bytes pending (on the Put side)

	u8				align0[4096-4*4-4*8-128];		// keep header/put/get all on seperate 4K pages

	//--------------------------------------------------------------------------------	
	
	volatile s64	Put;							// write pointer (not maseked)
	volatile u64	PutByte;						// total number of bytes 
	volatile u64	PutPktTS;						// pcap timestamp of last put packet 
	u8				align1[4096-3*8];				// keep header/put/get all on seperate 4K pages

	//--------------------------------------------------------------------------------	

	volatile s64	Get;							// read pointer	(not maseked)
	volatile u64	GetByte;						// read total bytes 
	volatile u64	GetPktTS;						// pcap tiemstamp of last read packet 
	u8				align2[4096-3*8];				// keep header/put/get all on seperate 4K pages

	fFMADRingPacket_t	Packet[FMADRING_ENTRYCNT];	// actual ring size does not need to be that deep

} __attribute__((packed)) fFMADRingHeader_t;

//---------------------------------------------------------------------------------------------
// warm the ring mapping : hugepages if the kernel/fs supports them, prefault every
// page, lock in RAM. the producer and consumer both walk every ring entry so this
// is applied symmetrically on both OpenTx and OpenRx. a lock from either side keeps
// the shared pages resident for both. note MADV_HUGEPAGE is per process (per VMA),
// so each side must advise its own mapping.
static inline void FMADRing_MapWarm(fFMADRingHeader_t* RING, const s8* Path)
{
	madvise(RING, sizeof(fFMADRingHeader_t), MADV_HUGEPAGE);
	madvise(RING, sizeof(fFMADRingHeader_t), MADV_WILLNEED);

	// prefault: read one byte per page so the hot loop never takes a fault
	// (no-op cost when OpenTx already faulted everything via its reset memset)
	{
		volatile u8* p = (volatile u8*)RING;
		u64 Touch = 0;
		for (u64 Off=0; Off < sizeof(fFMADRingHeader_t); Off += 4096)
		{
			Touch += p[Off];
		}
	}

	if (mlock(RING, sizeof(fFMADRingHeader_t)) == 0)
	{
		fprintf(stderr, "RING[%-50s] locked in RAM (%lli pages)\n", Path, (u64)(sizeof(fFMADRingHeader_t)/4096));
	}
}

//---------------------------------------------------------------------------------------------
// open fmad packet ring for tx 
static inline int FMADPacket_OpenTx(	int* 				pfd, 
										fFMADRingHeader_t** pRing, 
										bool 				IsReset, 
										const s8*		Path,
										bool				IsFlowControl,
										u64					TimeoutNS,
											u64					Depth					// ring depth, 0 = default (FMADRING_ENTRYCNT)
){
	// validate the depth request up front (0 = default). this runs on both the reset
	// and attach paths so an invalid depth is always rejected, never silently ignored.
	if (Depth == 0)		Depth = FMADRING_ENTRYCNT;
	if (Depth < 2 || Depth > FMADRING_ENTRYCNT || (Depth & (Depth-1)) != 0)
	{
		fprintf(stderr, "RING[%-50s] ERROR invalid depth %llu (must be power of 2, 2..%i)\n", Path, Depth, FMADRING_ENTRYCNT);
		return -1;
	}

	//check ring file size is correct
	struct stat s;
	memset(&s, 0, sizeof(s));
	stat(Path, &s);

	//including if no file created 
	if (s.st_size != sizeof(fFMADRingHeader_t))
	{
		fprintf(stderr, "RING[%-50s] Size missmatch %lli %lli\n", Path, (u64)s.st_size, (u64)sizeof(fFMADRingHeader_t) );

		int fd = open64(Path,  O_RDWR | O_CREAT, 0666);	
		if (fd < 0)
		{
			fprintf(stderr, "RING[%-50s] failed to create new ring  errno:%i %s\n", Path, errno, strerror(errno)); 
		}
		assert(fd > 0);

		ftruncate(fd, sizeof(fFMADRingHeader_t)); 
		close(fd);
	}

	// open
	int fd  = open64(Path,  O_RDWR, S_IRWXU | S_IRWXG | 0777);	
	if (fd < 0)
	{
		fprintf(stderr, "RING[%-50s] failed to create FMADRing file errno:%i %s\n",  Path, errno, strerror(errno));
		return -1;
	}

	// map it
	u8* Map = (u8*)mmap64(0, FMADRING_MAPSIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (Map == (u8*)-1)
	{
		fprintf(stderr, "RING[%-50s]failed to map RING\n", Path);
		return -1;	
	}

	fFMADRingHeader_t* RING = (fFMADRingHeader_t*)Map;

	// check version
	fprintf(stderr, "RING[%-50s] Size   : %li %i\n", Path, sizeof(fFMADRingHeader_t), FMADRING_MAPSIZE);
	fprintf(stderr, "RING[%-50s] Version: %8x %8x\n", Path, RING->Version, FMADRING_VERSION); 

	// version wrong then force reset
	if (RING->Version != FMADRING_VERSION)
	{
		fprintf(stderr, "RING[%-50s] version wrong force reset\n", Path);
		IsReset = true;
	}

	//reset ring
	if (IsReset)
	{
		memset(RING, 0, sizeof(fFMADRingHeader_t)); 

		RING->Size			= sizeof(fFMADRingHeader_t);		
		RING->SizePacket	= sizeof(fFMADRingPacket_t);		

		// ring depth : validated above, 0 has already been resolved to the default.
		// the file is always sized for the full array (see the ftruncate above), a smaller
		// depth simply uses fewer of the entries, so the ring file never has to be
		// recreated when the depth changes.
		RING->Depth			= Depth;
		RING->Mask			= Depth - 1;

		RING->Put			= 0;
		RING->Get			= 0;

		sfence();	

		// set version last as sential the ring has been setup
		RING->Version		= FMADRING_VERSION;		

		// copy path for debug 
		strncpy((char*)RING->Path, Path, sizeof(RING->Path));

		// fixed settings
		RING->IsTxFlowControl	= IsFlowControl;	
		RING->TxTimeout			= TimeoutNS;	
	}
	else if (Depth != RING->Depth)
	{
		// attaching to an existing ring : the depth cannot be changed while live
		// (Put/Get counters are modulo Mask), the existing depth is kept
		fprintf(stderr, "RING[%-50s] WARNING depth %llu ignored, ring already running at depth %lli\n", Path, Depth, (s64)RING->Depth);
	}

	// check everything matches 
	assert(RING->Size 		== sizeof(fFMADRingHeader_t)); 
	assert(RING->SizePacket	== sizeof(fFMADRingPacket_t)); 
	assert(RING->Depth 		<= FMADRING_ENTRYCNT); 	// runtime depth may be smaller than the array
	assert(RING->Mask		== RING->Depth - 1); 		// depth is always a power of 2

	fprintf(stderr, "RING[%-50s] Put:%llx %llx %p\n", RING->Path, RING->Put, RING->Put & RING->Mask, &RING->Put);
	fprintf(stderr, "RING[%-50s] Get:%llx %llx %p\n", RING->Path, RING->Get, RING->Get & RING->Mask, &RING->Get);

	// warm the mapping : hugepage advice, prefault, lock in RAM
	// (the reset memset above has already faulted every page when IsReset is set)
	FMADRing_MapWarm(RING, Path);

	// update files
	if (pfd) 	pfd[0] 		= fd;
	if (pRing) 	pRing[0] 	= RING;

	return 0;
}

//---------------------------------------------------------------------------------------------
// open fmad packet ring for rx 
static inline int FMADPacket_OpenRx(	int* 				pfd, 
										fFMADRingHeader_t** pRing, 
										bool 				IsWait, 
										const s8*		Path
){
	int fd = 0;	

	fd  = open64(Path,  O_RDWR, S_IRWXU | S_IRWXG | 0777);	
	if (fd < 0)
	{
		fprintf(stderr, "RING[%-50s] failed to create FMADRing file errno:%i %s\n",  Path, errno, strerror(errno));
		return -1;
	}

	// map it
	u8* Map = (u8*)mmap64(0, FMADRING_MAPSIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (Map == (u8*)-1)
	{
		fprintf(stderr, "RING[%-50s] failed to map RING\n", Path);
		return -1;	
	}

	fFMADRingHeader_t* RING = (fFMADRingHeader_t*)Map;

	// check version
	fprintf(stderr, "RING[%-50s] Size   : %li %i %i\n", Path, sizeof(fFMADRingHeader_t), RING->Size, FMADRING_MAPSIZE);
	fprintf(stderr, "RING[%-50s] Version: %8x %8x\n", Path, RING->Version, FMADRING_VERSION); 

	// version wrong then force reset
	if (RING->Version != FMADRING_VERSION)
	{
		fprintf(stderr, "RING[%-50s] version wrong\n", Path);
		assert(false);
	}

	// check everything matches 
	assert(RING->Size 		== sizeof(fFMADRingHeader_t)); 
	assert(RING->SizePacket	== sizeof(fFMADRingPacket_t)); 
	assert(RING->Depth 		<= FMADRING_ENTRYCNT); 	// runtime depth may be smaller than the array
	assert(RING->Mask		== RING->Depth - 1); 		// depth is always a power of 2

	//reset get point to current write pointer 
	RING->Get = RING->Put;

	fprintf(stderr, "RING[%-50s] Path:%s", Path, RING->Path);
	fprintf(stderr, "RING[%-50s] Put:%llx %llx\n", Path, RING->Put, RING->Put & RING->Mask);
	fprintf(stderr, "RING[%-50s] Get:%llx %llx\n", Path, RING->Get, RING->Get & RING->Mask);

	// warm the mapping : hugepage advice, prefault, lock in RAM
	FMADRing_MapWarm(RING, Path);

	// update files
	if (pfd) 	pfd[0] 		= fd;
	if (pRing) 	pRing[0] 	= RING;

	return 0;
}

//---------------------------------------------------------------------------------------------
// open fmad packet ring for monitoring only (read only) 
static inline int FMADPacket_OpenMon(	int* 				pfd, 
										fFMADRingHeader_t** pRing, 
										const s8*		Path
){
	int fd = 0;	

	fd  = open64(Path,  O_RDONLY, S_IRWXU | S_IRWXG | 0777);	
	if (fd < 0)
	{
		fprintf(stderr, "RING[%-50s] ERROR failed to open FMADRing file errno:%i %s\n",  Path, errno, strerror(errno));
		return -1;
	}

	// map it
	u8* Map = (u8*)mmap64(0, FMADRING_MAPSIZE, PROT_READ, MAP_SHARED, fd, 0);
	if (Map == (u8*)-1)
	{
		fprintf(stderr, "RING[%-50s] ERROR failed to map RING (read only)\n", Path);
		return -1;	
	}

	fFMADRingHeader_t* RING = (fFMADRingHeader_t*)Map;

	// version wrong then force reset
	if (RING->Version != FMADRING_VERSION)
	{
		fprintf(stderr, "RING[%-50s] ERROR version wrong\n", Path);
		return -1;
	}

	// check everything matches 
	assert(RING->Size 		== sizeof(fFMADRingHeader_t)); 
	assert(RING->SizePacket	== sizeof(fFMADRingPacket_t)); 
	assert(RING->Depth 		<= FMADRING_ENTRYCNT); 	// runtime depth may be smaller than the array
	assert(RING->Mask		== RING->Depth - 1); 		// depth is always a power of 2

	fprintf(stderr, "RING[%-50s] Status GOOD\n", Path);

	// update files
	if (pfd) 	pfd[0] 		= fd;
	if (pRing) 	pRing[0] 	= RING;

	return 0;
}


//---------------------------------------------------------------------------------------------
// write packet 
static inline int FMADPacket_SendV1(	fFMADRingHeader_t* 	RING, 
										u64 				TS, 
										u32 				LengthWire,
										u32 				LengthCapture,
										u32 				Port,
										u32					Flag,
										u64					StorageID,
										void*	 			Payload
									)
{
	// wait for space 
	u64 TS0 = rdtsc();
	while (RING->IsTxFlowControl)
	{
		s64 dQueue = RING->Put - RING->Get;
		if (dQueue < RING->Depth-1) break; 

		usleep(0);

		u64 dTSC = (rdtsc() - TS0);
		if (tsc2ns(dTSC) > RING->TxTimeout)
		{
			fprintf(stderr, "RING[%-50s] ERROR RING wait for drain timeout %lli > %lli\n", RING->Path, tsc2ns(dTSC), RING->TxTimeout);
			return -1;
		}
	}

	// write packet
	fFMADRingPacket_t* FPkt = &RING->Packet[ RING->Put & RING->Mask ];
	FPkt->TS				= TS;
	FPkt->LengthWire		= LengthWire;
	FPkt->LengthCapture		= LengthCapture;
	FPkt->Port				= 0; 
	FPkt->Flag				= Flag; 
	FPkt->StorageID			= StorageID; 
	memcpy(&FPkt->Payload[0], Payload, LengthCapture);

	sfence();

	// publish 
	RING->Put 				+= 1;
	RING->PutByte 			+= LengthCapture;
	RING->PutPktTS 			= TS;

	return LengthCapture;
}


//---------------------------------------------------------------------------------------------
// send EOF marker 
static inline int FMADPacket_SendEOFV1(	fFMADRingHeader_t* 	RING, u64 TS)
{
	// wait for space 
	u64 TS0 = rdtsc();
	while (RING->IsTxFlowControl)
	{
		s64 dQueue = RING->Put - RING->Get;
		if (dQueue < RING->Depth-1) break; 

		usleep(0);

		u64 dTSC = (rdtsc() - TS0);
		if (tsc2ns(dTSC) > RING->TxTimeout)
		{
			fprintf(stderr, "RING[%-50s] ERROR: RING wait for drain timeout EOF %lli %lli\n", RING->Path, tsc2ns(dTSC), RING->TxTimeout);
			return -1;
		}
	}

	// write packet
	fFMADRingPacket_t* FPkt = &RING->Packet[ RING->Put & RING->Mask ];
	FPkt->TS				= TS;
	FPkt->LengthWire		= 0;
	FPkt->LengthCapture		= 0;
	FPkt->Port				= 0; 
	FPkt->Flag				= FMADRING_FLAG_EOF; 

	sfence();

	// publish 
	RING->Put 				+= 1;
	RING->PutPktTS			= TS;

	return 0; 
}

//---------------------------------------------------------------------------------------------
// get a packet non-zero copy way but simple interface 
static inline int FMADPacket_RecvV1a(	fFMADRingHeader_t* RING, 
										bool IsWait,
										u64*		pTS,	
										u32*		pLengthWire,	
										u32*		pLengthCapture,	
										u32*		pPort,	
										u32*		pFlag,	
										u64*		pStorageID,	
										void*		Payload	
										) 
{
	fFMADRingPacket_t* Pkt = NULL;
	u32 Backoff = 0;
	do 
	{
		if (RING->Put != RING->Get)
		{
			if (RING->Put < RING->Get) break;

			Pkt = &RING->Packet[ RING->Get & RING->Mask ]; 
			break;
		}

		ndelay(100);
		Backoff++;

		// yeild the thread after a trying hard for a bit 
		if (Backoff > 100)
		{
			Backoff = 0;
			usleep(0);
		}

	} while (IsWait);

	if (!Pkt)
	{
		//ndelay(100);
		return 0;
	}

	// data stream finished
	if (Pkt->Flag & FMADRING_FLAG_EOF)
	{
		return -1;
	}

	// make copy of relevant data
	if (pTS) 			pTS[0] 				= Pkt->TS;
	if (pLengthWire) 	pLengthWire[0] 		= Pkt->LengthWire;
	if (pLengthCapture) pLengthCapture[0] 	= Pkt->LengthCapture;
	if (pPort)			pPort[0]			= Pkt->Port;
	if (pFlag)			pFlag[0]			= Pkt->Flag;
	if (pStorageID)		pStorageID[0]		= Pkt->StorageID;
	if (Payload)		memcpy(Payload, Pkt->Payload, Pkt->LengthCapture);

	//sfence();

	// next
	RING->Get 		+= 1;
	RING->GetByte 	+= Pkt->LengthCapture;
	RING->GetPktTS	= Pkt->TS; 

	return Pkt->LengthCapture;
}

// backwards compat
static inline int FMADPacket_RecvV1(	fFMADRingHeader_t* RING, 
										bool 		IsWait,
										u64*		pTS,	
										u32*		pLengthWire,	
										u32*		pLengthCapture,	
										u32*		pPort,	
										u32*		pFlag,	
										void*		Payload	
									) 
{

	return FMADPacket_RecvV1a(RING, IsWait, pTS, pLengthWire, pLengthCapture, pPort, pFlag, NULL, Payload);
}


//--------------------------------------------------------------------------------------------
// batch fetch : non blocking, fetch up to MaxCnt packets from the ring
// 
// returns the number of valid packets, pPkts[] is filled with pointers directly
// into the ring (zero copy). *pGet is advanced over all consumed entries,
// including invalid ones which are skipped. the batch stops at the EOF marker
// (the marker itself is not consumed) and sets *pIsEOF.
// 
// update the read pointer with FMADPacket_BatchCommitV1 once the batch data
// has been fully consumed 
// 
static inline u32 FMADPacket_RecvBatchV1(	fFMADRingHeader_t*	RING,
											s64*				pGet,		// local read pointer
											fFMADRingPacket_t**	pPkts,		// array of ring entry pointers
											u32					MaxCnt,		// max packets to fetch
											bool*				pIsEOF		// EOF marker encountered
										)
{
	if (pIsEOF) pIsEOF[0] = false;

	s64 Get = pGet[0];

	// snapshot the write pointer once per batch
	s64 Avail = RING->Put - Get;
	if (Avail <= 0) return 0;
	if (Avail > (s64)MaxCnt) Avail = MaxCnt;

	u32 N = 0;
	s64 Consumed = -1;
	for (s64 i=0; i < Avail; i++)
	{
		fFMADRingPacket_t* FP = &RING->Packet[ (Get + i) & RING->Mask ];

		// prefetch upcoming entries while working on this one
		// (12KB entry stride => every entry is a cache miss; +2 is the sweet spot,
		//  measured: +4 overshoots and pollutes, +2 hides ~200ns of latency)
		__builtin_prefetch(&RING->Packet[ (Get + i + 2) & RING->Mask ], 0, 3);

		// end of stream : stop at the EOF marker (it is not consumed)
		if (FP->Flag & FMADRING_FLAG_EOF)
		{
			if (pIsEOF) pIsEOF[0] = true;
			Consumed = i;
			break;
		}

		// sanitize : skip damaged entries, keep the pipeline running
		if (FP->LengthCapture == 0 || FP->LengthCapture >= 16*1024) continue;

		pPkts[N++] = FP;
	}

	// advance the local read pointer (skipped entries are also consumed)
	if (Consumed < 0) Consumed = Avail;		// loop ran to completion
	pGet[0] = Get + Consumed;

	return N;
}

//--------------------------------------------------------------------------------------------
// publish the read pointer after a batch has been fully consumed
// (one shared memory write per batch instead of one per packet)
static inline void FMADPacket_BatchCommitV1(	fFMADRingHeader_t*	RING,
													s64					Get,		// new read pointer (local)
													u64					ByteCnt,	// bytes consumed in this batch
													u64					LastTS		// timestamp of last packet consumed
												)
{
	RING->GetByte 	+= ByteCnt;
	if (LastTS) RING->GetPktTS = LastTS;
	RING->Get 		= Get;
}

// set/get the pending bytes 
static inline void FMADPacket_PendingByteSet(	fFMADRingHeader_t* RING, u64 PendingB)
{
	RING->PendingB = PendingB;
}
static inline u64 FMADPacket_PendingByteGet(	fFMADRingHeader_t* RING)
{
	return RING->PendingB;
}

//---------------------------------------------------------------------------------------------
// get total byte counts
static inline u64 FMADPacket_TotaBytePut( fFMADRingHeader_t* RING)
{
	return RING->PutByte;
}
static inline u64 FMADPacket_TotaByteGet( fFMADRingHeader_t* RING)
{
	return RING->GetByte;
}

//---------------------------------------------------------------------------------------------
// get timestamp of last Put and Get packet 
static inline u64 FMADPacket_PktTSPut( fFMADRingHeader_t* RING)
{
	return RING->PutPktTS;
}
static inline u64 FMADPacket_PktTSGet( fFMADRingHeader_t* RING)
{
	return RING->GetPktTS;
}

//---------------------------------------------------------------------------------------------
// common pcap fields 

// pcap headers
#define PCAPHEADER_MAGIC_NANO       0xa1b23c4d
#define PCAPHEADER_MAGIC_USEC       0xa1b2c3d4
#define PCAPHEADER_MAGIC_FMAD       0x1337bab3      // chunked FMAD packets
#define PCAPHEADER_MAGIC_FMADRING   0x1337bab7      // shm ring buffer interface
#define PCAPHEADER_MAJOR            2
#define PCAPHEADER_MINOR            4
#define PCAPHEADER_LINK_ETHERNET    1
#define PCAPHEADER_LINK_ERF         197

typedef struct
{
    u32             Magic;
    u16             Major;
    u16             Minor;
    u32             TimeZone;
    u32             SigFlag;
    u32             SnapLen;
    u32             Link;

} __attribute__((packed)) PCAPHeader_t;

typedef struct PCAPPacket_t
{
    u32             Sec;                    // time stamp sec since epoch
    u32             NSec;                   // nsec fraction since epoch

    u32             LengthCapture;          // captured length, inc trailing / aligned data
    u32             LengthWire;             // [14:0]  length on the wire
                                            // [15]    port number
                                            // [31:16] reserved

} __attribute__((packed)) PCAPPacket_t;

//---------------------------------------------------------------------------------------------

#endif

// vim:sw=4:ts=4

