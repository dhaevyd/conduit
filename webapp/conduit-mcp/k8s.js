import { sshExec } from './ssh.js';
import { shQuote } from './util.js';

const nsFlag = (ns) => (ns ? `-n ${shQuote(ns)}` : '-A');

export const k8sGet = (h, resource, { namespace, name } = {}) =>
  sshExec(h, `kubectl get ${shQuote(resource)} ${name ? shQuote(name) : ''} ${nsFlag(namespace)} -o wide`);

export const k8sDescribe = (h, resource, name, { namespace } = {}) =>
  sshExec(h, `kubectl describe ${shQuote(resource)} ${shQuote(name)} ${namespace ? `-n ${shQuote(namespace)}` : ''}`);

export const k8sLogs = (h, pod, { namespace, container, lines = 200, previous = false } = {}) => {
  const n = Math.max(1, Math.min(5000, parseInt(lines, 10) || 200));
  return sshExec(h,
    `kubectl logs ${shQuote(pod)} ${namespace ? `-n ${shQuote(namespace)}` : ''} ` +
    `${container ? `-c ${shQuote(container)}` : ''} ${previous ? '-p' : ''} --tail=${n}`
  );
};

export const k8sRolloutRestart = (h, resource, name, { namespace } = {}) =>
  sshExec(h, `kubectl rollout restart ${shQuote(resource)}/${shQuote(name)} ${namespace ? `-n ${shQuote(namespace)}` : ''}`);
