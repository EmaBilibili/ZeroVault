export interface AttachmentMeta {
	id: string;
	fileName: string;
	mimeType: string;
	sizeBytes: number;
	sha256Hex: string;
	chunkHashes: string[];
	chunkSize: number;
	createdAt: number;
}
