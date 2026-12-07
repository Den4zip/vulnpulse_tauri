import { invoke } from '@tauri-apps/api/core';
import type { ApplyImportRequest, ImportStatus, LocalImportSource } from '../../generated/contracts';

export function startLocalImport(source: LocalImportSource) {
  return invoke<ImportStatus>('start_local_import', { source });
}

export function getLocalImport() {
  return invoke<ImportStatus | null>('get_local_import');
}

export function applyLocalImport(request: ApplyImportRequest) {
  return invoke<void>('apply_local_import', { request });
}

export function cancelLocalImport(jobId: number) {
  return invoke<ImportStatus>('cancel_local_import', { jobId });
}
