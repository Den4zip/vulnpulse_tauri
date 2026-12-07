import { invoke } from '@tauri-apps/api/core';
import type {
  SetUpdateScheduleRequest, UpdateSchedulesDto,
} from '../../generated/contracts';

export const getUpdateSchedules = () => invoke<UpdateSchedulesDto>('get_update_schedules');

export const setUpdateSchedule = (request: SetUpdateScheduleRequest) =>
  invoke<UpdateSchedulesDto>('set_update_schedule', { request });
