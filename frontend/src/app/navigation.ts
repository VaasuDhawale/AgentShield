import { Activity, BarChart3, Bell, Bot, ClipboardCheck, Database, FileCheck2, Fingerprint, FlaskConical,
  LayoutDashboard, ListTree, Network, Plug, Radio, ScanLine, Settings, ShieldAlert, ShieldCheck, Users, type LucideIcon } from 'lucide-react';
import type { Profile } from '../services/contracts';

type Item = { path: string; label: string; icon: LucideIcon; permission?: string };
export const navigation: { group: string; items: Item[] }[] = [
  { group: 'Command center', items: [
    { path: '/', label: 'Overview', icon: LayoutDashboard },
    { path: '/live', label: 'Live Activity', icon: Radio, permission: 'audit:read' },
    { path: '/alerts', label: 'Security Alerts', icon: Bell, permission: 'audit:read' },
    { path: '/threats', label: 'Threat Intelligence', icon: ShieldAlert, permission: 'threats:read' },
  ] },
  { group: 'AI security', items: [
    { path: '/agents', label: 'AI Agents', icon: Bot, permission: 'agents:read' },
    { path: '/topology', label: 'Agent Topology', icon: Network, permission: 'agents:read' },
    { path: '/executions', label: 'Execution History', icon: ListTree, permission: 'agents:read' },
    { path: '/playground', label: 'Security Playground', icon: FlaskConical },
    { path: '/data-protection', label: 'Data Protection', icon: Database, permission: 'threats:read' },
  ] },
  { group: 'Governance', items: [
    { path: '/approvals', label: 'Human Approvals', icon: ClipboardCheck, permission: 'approvals:read' },
    { path: '/policies', label: 'Security Policies', icon: ShieldCheck, permission: 'policies:read' },
    { path: '/mcp', label: 'MCP & Tool Security', icon: Plug, permission: 'policies:read' },
    { path: '/incidents', label: 'Incident Management', icon: ScanLine, permission: 'incidents:read' },
  ] },
  { group: 'Observability', items: [
    { path: '/audit', label: 'Audit Logs', icon: Fingerprint, permission: 'audit:read' },
    { path: '/analytics', label: 'Security Analytics', icon: BarChart3, permission: 'audit:read' },
    { path: '/health', label: 'System Health', icon: Activity, permission: 'system:status:read' },
  ] },
  { group: 'Administration', items: [
    { path: '/integrations', label: 'Integrations', icon: Network, permission: 'policies:read' },
    { path: '/users', label: 'Users & Roles', icon: Users, permission: 'members:read' },
    { path: '/settings', label: 'Settings', icon: Settings },
  ] },
];

export function permitted(user: Profile, permission?: string) {
  return !permission || user.is_superuser || user.permissions.includes(permission);
}

export function routeItem(pathname: string) {
  return navigation.flatMap(group => group.items).find(item => pathname === item.path || pathname.startsWith(`${item.path}/`))
    ?? { label: 'Page unavailable', icon: FileCheck2 };
}
