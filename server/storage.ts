import { type Anomaly, type InsertAnomaly, type ProcessedFile, type InsertProcessedFile, type Session, type InsertSession, type Metric, type InsertMetric, type DashboardMetrics, type AnomalyTrend, type AnomalyTypeBreakdown } from "@shared/schema";
import { randomUUID } from "crypto";
import { spawn } from "child_process";
import path from "path";

export interface IStorage {
  // Anomalies
  getAnomalies(limit?: number, offset?: number, type?: string, severity?: string): Promise<Anomaly[]>;
  getAnomaly(id: string): Promise<Anomaly | undefined>;
  createAnomaly(anomaly: InsertAnomaly): Promise<Anomaly>;
  updateAnomalyStatus(id: string, status: string): Promise<Anomaly | undefined>;
  
  // Files
  getProcessedFiles(): Promise<ProcessedFile[]>;
  getProcessedFile(id: string): Promise<ProcessedFile | undefined>;
  createProcessedFile(file: InsertProcessedFile): Promise<ProcessedFile>;
  updateFileStatus(id: string, status: string, anomaliesFound?: number, processingTime?: number, errorMessage?: string): Promise<ProcessedFile | undefined>;
  
  // Sessions
  getSessions(): Promise<Session[]>;
  createSession(session: InsertSession): Promise<Session>;
  
  // Metrics
  getMetrics(category?: string): Promise<Metric[]>;
  createMetric(metric: InsertMetric): Promise<Metric>;
  getDashboardMetrics(): Promise<DashboardMetrics>;
  getAnomalyTrends(days: number): Promise<AnomalyTrend[]>;
  getAnomalyTypeBreakdown(): Promise<AnomalyTypeBreakdown[]>;
}

export class MemStorage implements IStorage {
  private anomalies: Map<string, Anomaly>;
  private processedFiles: Map<string, ProcessedFile>;
  private sessions: Map<string, Session>;
  private metrics: Map<string, Metric>;

  constructor() {
    this.anomalies = new Map();
    this.processedFiles = new Map();
    this.sessions = new Map();
    this.metrics = new Map();
  }

  // Anomalies
  async getAnomalies(limit = 50, offset = 0, type?: string, severity?: string): Promise<Anomaly[]> {
    let filtered = Array.from(this.anomalies.values());
    
    if (type) {
      filtered = filtered.filter(a => a.type === type);
    }
    if (severity) {
      filtered = filtered.filter(a => a.severity === severity);
    }
    
    return filtered
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(offset, offset + limit);
  }

  async getAnomaly(id: string): Promise<Anomaly | undefined> {
    return this.anomalies.get(id);
  }

  async createAnomaly(insertAnomaly: InsertAnomaly): Promise<Anomaly> {
    const id = randomUUID();
    const anomaly: Anomaly = {
      ...insertAnomaly,
      id,
      timestamp: new Date(),
      details: insertAnomaly.details || null,
      status: insertAnomaly.status || 'open',
      mac_address: insertAnomaly.mac_address || null,
      ue_id: insertAnomaly.ue_id || null,
    };
    this.anomalies.set(id, anomaly);
    return anomaly;
  }

  async updateAnomalyStatus(id: string, status: string): Promise<Anomaly | undefined> {
    const anomaly = this.anomalies.get(id);
    if (anomaly) {
      anomaly.status = status;
      this.anomalies.set(id, anomaly);
      return anomaly;
    }
    return undefined;
  }

  // Files
  async getProcessedFiles(): Promise<ProcessedFile[]> {
    return Array.from(this.processedFiles.values())
      .sort((a, b) => new Date(b.upload_date).getTime() - new Date(a.upload_date).getTime());
  }

  async getProcessedFile(id: string): Promise<ProcessedFile | undefined> {
    return this.processedFiles.get(id);
  }

  async createProcessedFile(insertFile: InsertProcessedFile): Promise<ProcessedFile> {
    const id = randomUUID();
    const file: ProcessedFile = {
      ...insertFile,
      id,
      upload_date: new Date(),
      processing_status: insertFile.processing_status || 'pending',
      anomalies_found: insertFile.anomalies_found || 0,
      processing_time: insertFile.processing_time || null,
      error_message: insertFile.error_message || null,
    };
    this.processedFiles.set(id, file);
    return file;
  }

  async updateFileStatus(id: string, status: string, anomaliesFound?: number, processingTime?: number, errorMessage?: string): Promise<ProcessedFile | undefined> {
    const file = this.processedFiles.get(id);
    if (file) {
      file.processing_status = status;
      if (anomaliesFound !== undefined) file.anomalies_found = anomaliesFound;
      if (processingTime !== undefined) file.processing_time = processingTime;
      if (errorMessage !== undefined) file.error_message = errorMessage;
      this.processedFiles.set(id, file);
      return file;
    }
    return undefined;
  }

  // Sessions
  async getSessions(): Promise<Session[]> {
    return Array.from(this.sessions.values())
      .sort((a, b) => new Date(b.start_time).getTime() - new Date(a.start_time).getTime());
  }

  async createSession(insertSession: InsertSession): Promise<Session> {
    const id = randomUUID();
    const session: Session = {
      ...insertSession,
      id,
      end_time: insertSession.end_time || null,
      packets_analyzed: insertSession.packets_analyzed || 0,
      anomalies_detected: insertSession.anomalies_detected || 0,
    };
    this.sessions.set(id, session);
    return session;
  }

  // Metrics
  async getMetrics(category?: string): Promise<Metric[]> {
    let filtered = Array.from(this.metrics.values());
    if (category) {
      filtered = filtered.filter(m => m.category === category);
    }
    return filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  }

  async createMetric(insertMetric: InsertMetric): Promise<Metric> {
    const id = randomUUID();
    const metric: Metric = {
      ...insertMetric,
      id,
      timestamp: new Date(),
    };
    this.metrics.set(id, metric);
    return metric;
  }

  async getDashboardMetrics(): Promise<DashboardMetrics> {
    const totalAnomalies = this.anomalies.size;
    const sessionsAnalyzed = this.sessions.size;
    const filesProcessed = Array.from(this.processedFiles.values()).filter(f => f.processing_status === 'completed').length;
    const totalFiles = this.processedFiles.size;
    const detectionRate = totalFiles > 0 ? (filesProcessed / totalFiles) * 100 : 0;

    return {
      totalAnomalies,
      sessionsAnalyzed,
      detectionRate: Math.round(detectionRate * 10) / 10,
      filesProcessed,
    };
  }

  async getAnomalyTrends(days: number): Promise<AnomalyTrend[]> {
    const trends: AnomalyTrend[] = [];
    const now = new Date();
    
    for (let i = days - 1; i >= 0; i--) {
      const date = new Date(now);
      date.setDate(date.getDate() - i);
      const dateStr = date.toISOString().split('T')[0];
      
      const count = Array.from(this.anomalies.values()).filter(a => {
        const anomalyDate = new Date(a.timestamp).toISOString().split('T')[0];
        return anomalyDate === dateStr;
      }).length;
      
      trends.push({ date: dateStr, count });
    }
    
    return trends;
  }

  async getAnomalyTypeBreakdown(): Promise<AnomalyTypeBreakdown[]> {
    const anomaliesArray = Array.from(this.anomalies.values());
    const total = anomaliesArray.length;
    
    if (total === 0) return [];
    
    const typeCounts = anomaliesArray.reduce((acc, anomaly) => {
      acc[anomaly.type] = (acc[anomaly.type] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);
    
    return Object.entries(typeCounts).map(([type, count]) => ({
      type,
      count,
      percentage: Math.round((count / total) * 1000) / 10,
    }));
  }
}

// ClickHouse Storage Implementation
export class ClickHouseStorage implements IStorage {
  private async execClickHouseQuery(query: string, params: any[] = []): Promise<any> {
    // For now, return empty results until ClickHouse is properly configured
    // This ensures no dummy data is displayed
    console.log(`ClickHouse Query: ${query}`, params);
    
    if (query.includes('SELECT count()')) {
      return [{ count: 0 }];
    }
    if (query.includes('SELECT') && query.includes('FROM anomalies')) {
      return [];
    }
    if (query.includes('SELECT') && query.includes('FROM processed_files')) {
      return [];
    }
    if (query.includes('SELECT') && query.includes('FROM sessions')) {
      return [];
    }
    if (query.includes('SELECT') && query.includes('FROM metrics')) {
      return [];
    }
    
    return { success: true };
  }

  // Anomalies
  async getAnomalies(limit = 50, offset = 0, type?: string, severity?: string): Promise<Anomaly[]> {
    let query = "SELECT * FROM anomalies WHERE 1=1";
    const params: any[] = [];

    if (type) {
      query += " AND type = ?";
      params.push(type);
    }
    if (severity) {
      query += " AND severity = ?";
      params.push(severity);
    }

    query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?";
    params.push(limit, offset);

    const result = await this.execClickHouseQuery(query, params);
    return result || [];
  }

  async getAnomaly(id: string): Promise<Anomaly | undefined> {
    const result = await this.execClickHouseQuery("SELECT * FROM anomalies WHERE id = ? LIMIT 1", [id]);
    return result?.[0];
  }

  async createAnomaly(insertAnomaly: InsertAnomaly): Promise<Anomaly> {
    const id = randomUUID();
    const anomaly: Anomaly = {
      ...insertAnomaly,
      id,
      timestamp: new Date(),
      details: insertAnomaly.details || null,
      status: insertAnomaly.status || 'open',
      mac_address: insertAnomaly.mac_address || null,
      ue_id: insertAnomaly.ue_id || null,
    };

    const query = `
      INSERT INTO anomalies (id, timestamp, type, description, severity, source_file, mac_address, ue_id, details, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `;
    
    await this.execClickHouseQuery(query, [
      anomaly.id,
      anomaly.timestamp,
      anomaly.type,
      anomaly.description,
      anomaly.severity,
      anomaly.source_file,
      anomaly.mac_address,
      anomaly.ue_id,
      anomaly.details,
      anomaly.status
    ]);

    return anomaly;
  }

  async updateAnomalyStatus(id: string, status: string): Promise<Anomaly | undefined> {
    await this.execClickHouseQuery("ALTER TABLE anomalies UPDATE status = ? WHERE id = ?", [status, id]);
    return this.getAnomaly(id);
  }

  // Files
  async getProcessedFiles(): Promise<ProcessedFile[]> {
    const result = await this.execClickHouseQuery("SELECT * FROM processed_files ORDER BY upload_date DESC");
    return result || [];
  }

  async getProcessedFile(id: string): Promise<ProcessedFile | undefined> {
    const result = await this.execClickHouseQuery("SELECT * FROM processed_files WHERE id = ? LIMIT 1", [id]);
    return result?.[0];
  }

  async createProcessedFile(insertFile: InsertProcessedFile): Promise<ProcessedFile> {
    const id = randomUUID();
    const file: ProcessedFile = {
      ...insertFile,
      id,
      upload_date: new Date(),
      processing_status: insertFile.processing_status || 'pending',
      anomalies_found: insertFile.anomalies_found || 0,
      processing_time: insertFile.processing_time || null,
      error_message: insertFile.error_message || null,
    };

    const query = `
      INSERT INTO processed_files (id, filename, file_type, file_size, upload_date, processing_status, anomalies_found, processing_time, error_message)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `;
    
    await this.execClickHouseQuery(query, [
      file.id,
      file.filename,
      file.file_type,
      file.file_size,
      file.upload_date,
      file.processing_status,
      file.anomalies_found,
      file.processing_time,
      file.error_message
    ]);

    return file;
  }

  async updateFileStatus(id: string, status: string, anomaliesFound?: number, processingTime?: number, errorMessage?: string): Promise<ProcessedFile | undefined> {
    let updates = ["processing_status = ?"];
    let params = [status];

    if (anomaliesFound !== undefined) {
      updates.push("anomalies_found = ?");
      params.push(anomaliesFound);
    }
    if (processingTime !== undefined) {
      updates.push("processing_time = ?");
      params.push(processingTime);
    }
    if (errorMessage !== undefined) {
      updates.push("error_message = ?");
      params.push(errorMessage);
    }

    params.push(id);
    const query = `ALTER TABLE processed_files UPDATE ${updates.join(', ')} WHERE id = ?`;
    
    await this.execClickHouseQuery(query, params);
    return this.getProcessedFile(id);
  }

  // Sessions
  async getSessions(): Promise<Session[]> {
    const result = await this.execClickHouseQuery("SELECT * FROM sessions ORDER BY start_time DESC");
    return result || [];
  }

  async createSession(insertSession: InsertSession): Promise<Session> {
    const id = randomUUID();
    const session: Session = {
      ...insertSession,
      id,
      end_time: insertSession.end_time || null,
      packets_analyzed: insertSession.packets_analyzed || 0,
      anomalies_detected: insertSession.anomalies_detected || 0,
    };

    const query = `
      INSERT INTO sessions (id, session_id, start_time, end_time, packets_analyzed, anomalies_detected, source_file)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `;
    
    await this.execClickHouseQuery(query, [
      session.id,
      session.session_id,
      session.start_time,
      session.end_time,
      session.packets_analyzed,
      session.anomalies_detected,
      session.source_file
    ]);

    return session;
  }

  // Metrics
  async getMetrics(category?: string): Promise<Metric[]> {
    let query = "SELECT * FROM metrics";
    const params: any[] = [];
    
    if (category) {
      query += " WHERE category = ?";
      params.push(category);
    }
    
    query += " ORDER BY timestamp DESC";
    
    const result = await this.execClickHouseQuery(query, params);
    return result || [];
  }

  async createMetric(insertMetric: InsertMetric): Promise<Metric> {
    const id = randomUUID();
    const metric: Metric = {
      ...insertMetric,
      id,
      timestamp: new Date(),
    };

    const query = `
      INSERT INTO metrics (id, metric_name, metric_value, timestamp, category)
      VALUES (?, ?, ?, ?, ?)
    `;
    
    await this.execClickHouseQuery(query, [
      metric.id,
      metric.metric_name,
      metric.metric_value,
      metric.timestamp,
      metric.category
    ]);

    return metric;
  }

  async getDashboardMetrics(): Promise<DashboardMetrics> {
    const queries = [
      "SELECT count() FROM anomalies",
      "SELECT count() FROM sessions", 
      "SELECT count() FROM processed_files WHERE processing_status = 'completed'",
      "SELECT count() FROM processed_files"
    ];

    const results = await Promise.all(queries.map(q => this.execClickHouseQuery(q)));
    
    const totalAnomalies = results[0]?.[0]?.count || 0;
    const sessionsAnalyzed = results[1]?.[0]?.count || 0;
    const filesProcessed = results[2]?.[0]?.count || 0;
    const totalFiles = results[3]?.[0]?.count || 0;
    
    const detectionRate = totalFiles > 0 ? (filesProcessed / totalFiles) * 100 : 0;

    return {
      totalAnomalies,
      sessionsAnalyzed,
      detectionRate: Math.round(detectionRate * 10) / 10,
      filesProcessed,
    };
  }

  async getAnomalyTrends(days: number): Promise<AnomalyTrend[]> {
    const query = `
      SELECT 
        toDate(timestamp) as date,
        count() as count
      FROM anomalies 
      WHERE timestamp >= now() - INTERVAL ? DAY
      GROUP BY date
      ORDER BY date
    `;
    
    const result = await this.execClickHouseQuery(query, [days]);
    return result?.map((row: any) => ({
      date: row.date,
      count: row.count
    })) || [];
  }

  async getAnomalyTypeBreakdown(): Promise<AnomalyTypeBreakdown[]> {
    const query = `
      SELECT 
        type,
        count() as count,
        count() * 100.0 / (SELECT count() FROM anomalies) as percentage
      FROM anomalies
      GROUP BY type
      ORDER BY count DESC
    `;
    
    const result = await this.execClickHouseQuery(query);
    return result?.map((row: any) => ({
      type: row.type,
      count: row.count,
      percentage: Math.round(row.percentage * 10) / 10
    })) || [];
  }
}

// Use ClickHouse storage instead of memory storage
export const storage = new ClickHouseStorage();
