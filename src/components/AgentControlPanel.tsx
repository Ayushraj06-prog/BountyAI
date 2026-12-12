import React, { useEffect, useState } from 'react';
import type {
  AgentDescriptor,
  AgentName,
  AgentTaskRecord,
  AgentTaskStatus,
  ProgramSummary,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';
import { PlatformImportCard } from './PlatformImportCard.tsx';

interface AgentControlPanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
}

function statusClass(status: AgentTaskStatus): string {
  switch (status) {
    case 'COMPLETED':
      return 'text-[#15803D] font-semibold';
    case 'RUNNING':
    case 'AUTH_CHECK':
      return 'text-[#1D4ED8] font-semibold';
    case 'AWAITING_APPROVAL':
    case 'QUEUED':
      return 'text-[#B45309] font-semibold';
    case 'FAILED':
    case 'CANCELLED':
      return 'text-[#B91C1C] font-semibold';
    default:
      return 'text-slate-600';
  }
}

export const AgentControlPanel: React.FC<AgentControlPanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefreshGlobal,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;

  const [agents, setAgents] = useState<AgentDescriptor[]>([]);
  const [tasks, setTasks] = useState<AgentTaskRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [runningWorkflow, setRunningWorkflow] = useState(false);
  const [busyTaskId, setBusyTaskId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [selectedAgent, setSelectedAgent] = useState<AgentName>('ProgramIntelligenceAgent');
  const [taskType, setTaskType] = useState('AUDIT_PROGRAM_POLICY');
  const [requireApproval, setRequireApproval] = useState(false);
  const [autoExecute, setAutoExecute] = useState(true);
  const [enqueuing, setEnqueuing] = useState(false);
  const [showPlatformSync, setShowPlatformSync] = useState(true);

  const loadOrchestrator = async () => {
    try {
      const data = await api.getAgentsAndTasks();
      setAgents(data.agents);
      setTasks(data.tasks);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load orchestrator state');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadOrchestrator();
  }, []);

  const handleAgentSelection = (nextAgent: AgentName) => {
    setSelectedAgent(nextAgent);
    const descriptor = agents.find((a) => a.name === nextAgent);
    if (descriptor && descriptor.supportedTasks.length > 0) {
      setTaskType(descriptor.supportedTasks[0]);
    }
  };

  const handleRunWorkflow = async () => {
    if (!activeProgram) return;
    setRunningWorkflow(true);
    setError(null);
    setNotice(null);
    try {
      const workflowTasks = await api.runWorkflow(activeProgram.id);
      setNotice(
        `Multi-agent workflow executed for ${activeProgram.name} (${workflowTasks.length} pipeline tasks).`,
      );
      await Promise.all([loadOrchestrator(), onRefreshGlobal()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Workflow execution failed');
    } finally {
      setRunningWorkflow(false);
    }
  };

  const handleEnqueue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram) return;
    setEnqueuing(true);
    setError(null);
    setNotice(null);
    try {
      const created = await api.enqueueTask({
        programId: activeProgram.id,
        agentName: selectedAgent,
        taskType,
        requireApproval,
        autoExecute: requireApproval ? false : autoExecute,
      });
      setNotice(`Task ${created.taskType} (${created.agentName}) status: ${created.status}.`);
      await Promise.all([loadOrchestrator(), onRefreshGlobal()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to enqueue agent task');
    } finally {
      setEnqueuing(false);
    }
  };

  const handleExecuteTask = async (taskId: string) => {
    setBusyTaskId(taskId);
    setError(null);
    try {
      await api.executeTask(taskId);
      await Promise.all([loadOrchestrator(), onRefreshGlobal()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to execute task');
    } finally {
      setBusyTaskId(null);
    }
  };

  const handleCancelTask = async (taskId: string) => {
    setBusyTaskId(taskId);
    setError(null);
    try {
      await api.cancelTask(taskId);
      await Promise.all([loadOrchestrator(), onRefreshGlobal()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel task');
    } finally {
      setBusyTaskId(null);
    }
  };

  const currentDescriptor = agents.find((a) => a.name === selectedAgent);
  const filteredTasks = activeProgram
    ? tasks.filter((t) => t.programId === activeProgram.id)
    : tasks;

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Multi-Agent Orchestrator
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Coordinate all 8 specialized research agents with persistent SQLite task queues,
            dependency DAG execution, human approval pauses, and instant cancellation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            value={activeProgram?.id ?? ''}
            onChange={(e) => onSelectProgram(e.target.value)}
            className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
          >
            {programs.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>

          <button
            type="button"
            disabled={runningWorkflow || !activeProgram}
            onClick={() => void handleRunWorkflow()}
            className="px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg whitespace-nowrap"
          >
            {runningWorkflow ? 'Running DAG Pipeline...' : 'Run Full Intelligence Workflow'}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-[#B91C1C]">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-800">
          {notice}
        </div>
      )}

      {/* ProgramIntelligenceAgent Direct Platform Sync (HackerOne & Bugcrowd) */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-slate-500">
            ProgramIntelligenceAgent · External Scope Sync
          </span>
          <button
            type="button"
            onClick={() => setShowPlatformSync((prev) => !prev)}
            className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
          >
            {showPlatformSync ? 'Collapse Platform Sync' : 'Expand HackerOne / Bugcrowd Sync'}
          </button>
        </div>
        {showPlatformSync && (
          <PlatformImportCard
            activeProgram={activeProgram}
            onImported={async (res) => {
              setNotice(res.summary);
              await Promise.all([loadOrchestrator(), onRefreshGlobal()]);
              onSelectProgram(res.program.id);
            }}
          />
        )}
      </div>

      {/* 8-Agent Registry */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Registered Specialized Agents</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Every agent operates strictly behind the non-AI Authorization Engine
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500">
            {agents.length} agents registered
          </span>
        </div>

        {loading ? (
          <div className="p-6 text-sm text-slate-500">Loading agent registry...</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                  <th className="py-3 px-6">Agent</th>
                  <th className="py-3 px-4">Responsibility</th>
                  <th className="py-3 px-4">Supported Tasks</th>
                  <th className="py-3 px-4 text-right">Active</th>
                  <th className="py-3 px-6 text-right">Completed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {agents.map((agent) => (
                  <tr key={agent.name} className="hover:bg-slate-50/70">
                    <td className="py-3 px-6 font-mono font-semibold text-slate-900 whitespace-nowrap">
                      {agent.name}
                    </td>
                    <td className="py-3 px-4 text-slate-600">{agent.role}</td>
                    <td className="py-3 px-4 font-mono text-slate-500">
                      {agent.supportedTasks.join(' · ')}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                      {agent.activeTasks}
                    </td>
                    <td className="py-3 px-6 text-right font-mono tabular-nums text-[#15803D] font-medium">
                      {agent.completedTasks}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Enqueue Single Agent Task */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <h2 className="text-base font-semibold text-slate-900 mb-4">Dispatch Individual Agent Task</h2>
        <form onSubmit={handleEnqueue} className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-4">
            <label className="block text-xs font-medium text-slate-700 mb-1">Agent</label>
            <select
              value={selectedAgent}
              onChange={(e) => handleAgentSelection(e.target.value as AgentName)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg bg-white"
            >
              {agents.map((a) => (
                <option key={a.name} value={a.name}>
                  {a.name}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3">
            <label className="block text-xs font-medium text-slate-700 mb-1">Task Type</label>
            <select
              value={taskType}
              onChange={(e) => setTaskType(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg bg-white"
            >
              {(currentDescriptor?.supportedTasks ?? [taskType]).map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-3 flex flex-col gap-1.5 text-xs text-slate-700 pb-1">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={requireApproval}
                onChange={(e) => setRequireApproval(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Pause for human approval</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={autoExecute && !requireApproval}
                disabled={requireApproval}
                onChange={(e) => setAutoExecute(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Execute immediately</span>
            </label>
          </div>

          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={enqueuing || !activeProgram}
              className="w-full px-4 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 disabled:opacity-50 rounded-lg"
            >
              {enqueuing ? 'Dispatching...' : 'Enqueue Task'}
            </button>
          </div>
        </form>
      </section>

      {/* Task Queue & Execution History */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Task Queue &amp; Execution History
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Showing tasks for {activeProgram?.name ?? 'all programs'}
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500">
            {filteredTasks.length} tasks
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-3 px-6">Agent &amp; Task</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Summary / Output</th>
                <th className="py-3 px-4">Updated</th>
                <th className="py-3 px-6 text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {filteredTasks.map((task) => {
                const canRun = task.status === 'QUEUED' || task.status === 'AWAITING_APPROVAL';
                const canCancel =
                  task.status === 'QUEUED' ||
                  task.status === 'AWAITING_APPROVAL' ||
                  task.status === 'RUNNING';
                const summaryText = task.errorMessage
                  ? task.errorMessage
                  : Object.keys(task.result ?? {}).length > 0
                    ? JSON.stringify(task.result)
                    : 'Pending execution';

                return (
                  <tr key={task.id} className="hover:bg-slate-50/70 align-top">
                    <td className="py-3 px-6">
                      <p className="font-mono font-semibold text-slate-900">{task.agentName}</p>
                      <p className="font-mono text-slate-500 mt-0.5">
                        {task.taskType}
                        {task.dependsOnTaskId ? ` · dep:${task.dependsOnTaskId.slice(0, 8)}` : ''}
                      </p>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap font-mono">
                      <span className={statusClass(task.status)}>{task.status}</span>
                    </td>
                    <td className="py-3 px-4 max-w-md">
                      <p className="font-mono text-[11px] text-slate-600 break-all line-clamp-2">
                        {summaryText}
                      </p>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      {new Date(task.updatedAt).toLocaleString()}
                    </td>
                    <td className="py-3 px-6 text-right whitespace-nowrap space-x-2">
                      {canRun && (
                        <button
                          type="button"
                          disabled={busyTaskId === task.id}
                          onClick={() => void handleExecuteTask(task.id)}
                          className="text-xs font-medium text-[#1D4ED8] hover:underline disabled:opacity-50"
                        >
                          Execute
                        </button>
                      )}
                      {canCancel && (
                        <button
                          type="button"
                          disabled={busyTaskId === task.id}
                          onClick={() => void handleCancelTask(task.id)}
                          className="text-xs font-medium text-[#B91C1C] hover:underline disabled:opacity-50"
                        >
                          Cancel
                        </button>
                      )}
                      {!canRun && !canCancel && <span className="text-slate-400">—</span>}
                    </td>
                  </tr>
                );
              })}
              {filteredTasks.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-sm text-slate-500">
                    No tasks executed for this program yet. Run the full intelligence workflow above.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
