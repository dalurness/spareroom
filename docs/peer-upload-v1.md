# Peer upload v1

This document specifies the standalone SRU1 component. The [running multi-host service](multi-host.md#protocol-and-compatibility) carries uploads via SRP2 (SRP3 after offline majority recovery) and shares the admission gate and [transfer journal](worker-transfer-journal.md) with repair and drain operations.

One connection carries one upload under TLS 1.3 with client authentication, a private trust store and ALPN spareroom-peer/1. Both endpoints check active enrollment and the exact certificate approved for the device. The caller must supply trusted time, enforce deadlines and resolve the current transfer grant from committed state, including sender, receiver, generation and zone revision. No public upload listener is enabled.

The request is ASCII SRU1 then the 122-byte unsigned body of the [worker receipt](worker-receipt-v1.md). Compare every byte to the authorized allocation before admission. The worker sends byte 1 only when ready to read. The sender then supplies exactly the committed byte count, at most 4 MiB plus 32 bytes. The worker replies with byte 2 and the 186-byte signed receipt after durable installation. For a completed retry the worker may immediately return byte 2 and the verified receipt without another body.

Close on any failure. Ignore unsigned acknowledgments. Verify the returned signature, cluster, worker and all allocation fields before counting a replica. Retry only for the same live allocation. Use the Linux sampler under the shared volume gate and reconcile the journal before admitting work.
