import { sshExec } from './ssh.js';
import { operand, clampInt } from './util.js';

const nsFlag = (ns, fallback = '') => (ns ? `-n ${operand(ns, 'namespace')}` : fallback);

export const k8sGet = async (h, resource, { namespace, name } = {}) =>
  sshExec(h, `kubectl get ${operand(resource, 'resource')} ${name ? operand(name, 'name') : ''} ${nsFlag(namespace, '-A')} -o wide`);

export const k8sDescribe = async (h, resource, name, { namespace } = {}) =>
  sshExec(h, `kubectl describe ${operand(resource, 'resource')} ${operand(name, 'name')} ${nsFlag(namespace)}`);

export const k8sLogs = async (h, pod, { namespace, container, lines, previous = false } = {}) =>
  sshExec(h, `kubectl logs ${operand(pod, 'pod')} ${nsFlag(namespace)} ` +
    `${container ? `-c ${operand(container, 'container')}` : ''} ${previous ? '-p' : ''} --tail=${clampInt(lines, 200, 1, 5000)}`);

export const k8sRolloutRestart = async (h, resource, name, { namespace } = {}) =>
  sshExec(h, `kubectl rollout restart ${operand(resource, 'resource')}/${operand(name, 'name')} ${nsFlag(namespace)}`);
