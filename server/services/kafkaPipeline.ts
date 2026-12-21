import type { KafkaTopicStats } from '../../src/types/siem.ts';

interface TopicEntry {
  topic: string;
  partitions: number;
  messagesIn: number;
  consumerGroup: string;
  lag: number;
  lastOffset: number;
}

const brokerList = process.env['KAFKA_BROKERS']?.trim() ?? '';
const isExternalKafka = Boolean(brokerList);

const topics = new Map<string, TopicEntry>([
  [
    'siem.raw.sysmon',
    {
      topic: 'siem.raw.sysmon',
      partitions: 3,
      messagesIn: 0,
      consumerGroup: 'spytech94-normalizer',
      lag: 0,
      lastOffset: 0,
    },
  ],
  [
    'siem.raw.winlogbeat',
    {
      topic: 'siem.raw.winlogbeat',
      partitions: 3,
      messagesIn: 0,
      consumerGroup: 'spytech94-normalizer',
      lag: 0,
      lastOffset: 0,
    },
  ],
  [
    'siem.raw.filebeat',
    {
      topic: 'siem.raw.filebeat',
      partitions: 3,
      messagesIn: 0,
      consumerGroup: 'spytech94-normalizer',
      lag: 0,
      lastOffset: 0,
    },
  ],
  [
    'siem.raw.suricata',
    {
      topic: 'siem.raw.suricata',
      partitions: 4,
      messagesIn: 0,
      consumerGroup: 'spytech94-ids-parser',
      lag: 0,
      lastOffset: 0,
    },
  ],
  [
    'siem.enriched.events',
    {
      topic: 'siem.enriched.events',
      partitions: 6,
      messagesIn: 0,
      consumerGroup: 'spytech94-sigma-engine',
      lag: 0,
      lastOffset: 0,
    },
  ],
  [
    'siem.alerts.live',
    {
      topic: 'siem.alerts.live',
      partitions: 2,
      messagesIn: 0,
      consumerGroup: 'spytech94-ws-fanout',
      lag: 0,
      lastOffset: 0,
    },
  ],
]);

export function getKafkaStatus() {
  return {
    configured: isExternalKafka,
    brokers: isExternalKafka ? brokerList : 'in-process pipeline broker',
    label: isExternalKafka ? 'External Kafka connected' : 'In-process broker active',
  };
}

export function recordTopicPublish(topic: string, count = 1) {
  const entry = topics.get(topic);
  if (!entry) return;
  entry.messagesIn += count;
  entry.lastOffset += count;
  entry.lag = Math.max(0, entry.lag + count);
}

export function recordTopicCommit(topic: string, count = 1) {
  const entry = topics.get(topic);
  if (!entry) return;
  entry.lag = Math.max(0, entry.lag - count);
}

export function getKafkaTopicStats(): KafkaTopicStats[] {
  const mode = isExternalKafka ? 'kafka-cluster' : 'in-process';
  return Array.from(topics.values()).map((t) => ({ ...t, mode }));
}
