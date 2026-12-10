/**
 * 任务服务
 * 管理任务和任务步骤
 */
import { insert, queryAll, queryOne, execute } from '../db/database.js';
import { insertAudit } from './auth.js';

export interface TaskInput {
  taskId: string;
  identityKey: string;
  taskName: string;
  priority: string;
  isDemo: boolean;
  steps?: Array<{ seq: number; name: string }>;
}

export interface TaskUpdate {
  status?: string;
  progress?: number;
}

/** 创建任务 */
export function createTask(task: TaskInput): number {
  const taskRowId = insert(
    `INSERT INTO tasks (task_id, identity_key, task_name, status, priority, is_demo, started_at) VALUES (?, ?, ?, 'running', ?, ?, datetime('now'))`,
    [task.taskId, task.identityKey, task.taskName, task.priority, task.isDemo ? 1 : 0],
  );

  // 创建步骤
  if (task.steps) {
    for (const step of task.steps) {
      insert(
        `INSERT INTO task_steps (task_id, step_seq, step_name, status, is_demo) VALUES (?, ?, ?, 'pending', ?)`,
        [task.taskId, step.seq, step.name, task.isDemo ? 1 : 0],
      );
    }
  }

  insertAudit('task_created', task.identityKey, `task_id=${task.taskId}`, null, '127.0.0.1');
  return taskRowId;
}

/** 更新任务状态 */
export function updateTask(taskId: string, update: TaskUpdate): void {
  const fields: string[] = [];
  const params: (string | number)[] = [];

  if (update.status) {
    fields.push('status = ?');
    params.push(update.status);
    if (update.status === 'completed' || update.status === 'failed' || update.status === 'cancelled') {
      fields.push('completed_at = datetime(\'now\')');
    }
  }
  if (update.progress !== undefined) {
    fields.push('progress = ?');
    params.push(update.progress);
  }

  fields.push('updated_at = datetime(\'now\')');
  params.push(taskId);

  execute(`UPDATE tasks SET ${fields.join(', ')} WHERE task_id = ?`, params);
}

/** 更新任务步骤状态 */
export function updateTaskStep(taskId: string, stepSeq: number, status: string, detail?: string): void {
  if (status === 'running') {
    execute(
      `UPDATE task_steps SET status = 'running', started_at = datetime('now'), detail = ? WHERE task_id = ? AND step_seq = ?`,
      [detail ?? null, taskId, stepSeq],
    );
  } else if (status === 'completed' || status === 'failed') {
    execute(
      `UPDATE task_steps SET status = ?, completed_at = datetime('now'), detail = ? WHERE task_id = ? AND step_seq = ?`,
      [status, detail ?? null, taskId, stepSeq],
    );
  } else {
    execute(
      `UPDATE task_steps SET status = ?, detail = ? WHERE task_id = ? AND step_seq = ?`,
      [status, detail ?? null, taskId, stepSeq],
    );
  }
}

/** 获取任务列表 */
export function listTasks(identityKey?: string, status?: string): Array<{
  id: number;
  taskId: string;
  identityKey: string;
  taskName: string;
  status: string;
  priority: string;
  progress: number;
  startedAt: string;
  completedAt: string;
  isDemo: boolean;
  createdAt: string;
}> {
  let sql = `SELECT id, task_id as taskId, identity_key as identityKey, task_name as taskName, status, priority, progress,
    started_at as startedAt, completed_at as completedAt, is_demo as isDemo, created_at as createdAt FROM tasks`;
  const params: (string | number)[] = [];
  const conditions: string[] = [];

  if (identityKey) {
    conditions.push('identity_key = ?');
    params.push(identityKey);
  }
  if (status) {
    conditions.push('status = ?');
    params.push(status);
  }

  if (conditions.length > 0) {
    sql += ' WHERE ' + conditions.join(' AND ');
  }
  sql += ' ORDER BY created_at DESC';

  return queryAll(sql, params);
}

/** 获取任务详情（含步骤） */
export function getTaskDetail(taskId: string): {
  task: Record<string, unknown> | null;
  steps: Array<{
    id: number;
    stepSeq: number;
    stepName: string;
    status: string;
    detail: string;
    startedAt: string;
    completedAt: string;
    isDemo: boolean;
  }>;
} {
  const task = queryOne<Record<string, unknown>>(
    `SELECT id, task_id as taskId, identity_key as identityKey, task_name as taskName, status, priority, progress,
    started_at as startedAt, completed_at as completedAt, is_demo as isDemo, created_at as createdAt FROM tasks WHERE task_id = ?`,
    [taskId],
  );

  const steps = queryAll<{
    id: number;
    stepSeq: number;
    stepName: string;
    status: string;
    detail: string;
    startedAt: string;
    completedAt: string;
    isDemo: boolean;
  }>(
    `SELECT id, step_seq as stepSeq, step_name as stepName, status, detail, started_at as startedAt, completed_at as completedAt, is_demo as isDemo
     FROM task_steps WHERE task_id = ? ORDER BY step_seq`,
    [taskId],
  );

  return { task, steps };
}

/** 创建/更新智能体 */
export function upsertAgent(agent: {
  agentId: string;
  identityKey: string;
  agentName: string;
  agentType: string;
  status: string;
  isDemo: boolean;
}): void {
  const existing = queryOne<{ id: number }>(
    'SELECT id FROM agents WHERE agent_id = ?',
    [agent.agentId],
  );

  if (existing) {
    execute(
      `UPDATE agents SET identity_key = ?, agent_name = ?, agent_type = ?, status = ?, last_heartbeat_at = datetime('now'), updated_at = datetime('now') WHERE agent_id = ?`,
      [agent.identityKey, agent.agentName, agent.agentType, agent.status, agent.agentId],
    );
  } else {
    insert(
      `INSERT INTO agents (agent_id, identity_key, agent_name, agent_type, status, last_heartbeat_at, is_demo) VALUES (?, ?, ?, ?, ?, datetime('now'), ?)`,
      [agent.agentId, agent.identityKey, agent.agentName, agent.agentType, agent.status, agent.isDemo ? 1 : 0],
    );
  }
}

/** 更新智能体心跳 */
export function updateAgentHeartbeat(agentId: string, status: string, currentTaskId?: string): void {
  execute(
    `UPDATE agents SET status = ?, last_heartbeat_at = datetime('now'), current_task_id = ?, updated_at = datetime('now') WHERE agent_id = ?`,
    [status, currentTaskId ?? null, agentId],
  );
}

/** 获取智能体列表 */
export function listAgents(identityKey?: string): Array<{
  id: number;
  agentId: string;
  identityKey: string;
  agentName: string;
  agentType: string;
  status: string;
  lastHeartbeatAt: string;
  currentTaskId: string;
  isDemo: boolean;
}> {
  if (identityKey) {
    return queryAll(
      `SELECT id, agent_id as agentId, identity_key as identityKey, agent_name as agentName, agent_type as agentType,
       status, last_heartbeat_at as lastHeartbeatAt, current_task_id as currentTaskId, is_demo as isDemo
       FROM agents WHERE identity_key = ? ORDER BY agent_name`,
      [identityKey],
    );
  }
  return queryAll(
    `SELECT id, agent_id as agentId, identity_key as identityKey, agent_name as agentName, agent_type as agentType,
     status, last_heartbeat_at as lastHeartbeatAt, current_task_id as currentTaskId, is_demo as isDemo
     FROM agents ORDER BY identity_key, agent_name`,
  );
}
