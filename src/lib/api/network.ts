import { invoke } from '@tauri-apps/api/core';
import type {
  FeedJobDto,
  CisaSummaryDto,
  NvdHistoryDto,
  NvdSummaryDto,
} from '../../generated/contracts';

export const getNetworkEnabled = () => invoke<boolean>('get_network_enabled');
export const setNetworkEnabled = (enabled: boolean) => invoke<boolean>('set_network_enabled', { enabled });
export const getCisaSummary = () => invoke<CisaSummaryDto | null>('get_cisa_summary');
export const getCisaJob = () => invoke<FeedJobDto | null>('get_cisa_job');
export const startCisaRefresh = () => invoke<FeedJobDto>('start_cisa_refresh');
export const cancelCisaJob = (jobId: number) => invoke<void>('cancel_cisa_job', { jobId });
export const getNvdSummary = () => invoke<NvdSummaryDto | null>('get_nvd_summary');
export const getNvdKeyStatus = () => invoke<boolean>('get_nvd_key_status');
export const setNvdKey = (apiKey: string) => invoke<boolean>('set_nvd_key', { apiKey });
export const clearNvdKey = () => invoke<boolean>('clear_nvd_key');
export const getNvdJob = () => invoke<FeedJobDto | null>('get_nvd_job');
export const startNvdRefresh = () => invoke<FeedJobDto>('start_nvd_refresh');
export const cancelNvdJob = (jobId: number) => invoke<void>('cancel_nvd_job', { jobId });
export const getNvdHistory = () => invoke<NvdHistoryDto | null>('get_nvd_history');
export const getNvdHistoryJob = () => invoke<FeedJobDto | null>('get_nvd_history_job');
export const startNvdHistory = () => invoke<FeedJobDto>('start_nvd_history');
export const cancelNvdHistoryJob = (jobId: number) => invoke<void>('cancel_nvd_history_job', { jobId });
