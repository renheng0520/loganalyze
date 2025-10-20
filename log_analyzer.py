#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CDN日志分析工具
用于解析和分析CDN访问日志
"""

import gzip
import os
import pandas as pd
import json
from datetime import datetime
from collections import defaultdict, Counter
import argparse

class CDNLogAnalyzer:
    def __init__(self):
        # 定义日志字段映射
        self.field_mapping = {
            0: "请求时间",
            1: "客户端IP", 
            2: "被访问的域名",
            3: "URL",
            4: "本次访问字节数大小",
            5: "country_id",
            6: "省份",
            7: "运营商", 
            8: "HTTP状态码",
            9: "Referer信息",
            10: "响应时间(毫秒)",
            11: "User-Agent信息",
            12: "Range参数",
            13: "HTTP Method",
            14: "流ID",
            15: "缓存HIT/MISS",
            16: "节点IP",
            17: "服务器地区",
            18: "服务器国家",
            19: "connect_fd",
            20: "丢包率",
            21: "rtt"
        }
        
        self.logs_data = []
        
    def extract_and_parse_logs(self, log_directory="log"):
        """提取并解析所有压缩日志文件"""
        print(f"开始解析 {log_directory} 目录下的日志文件...")
        
        if not os.path.exists(log_directory):
            print(f"错误: 目录 {log_directory} 不存在")
            return
            
        gz_files = [f for f in os.listdir(log_directory) if f.endswith('.gz')]
        
        if not gz_files:
            print(f"在 {log_directory} 目录下没有找到 .gz 文件")
            return
            
        print(f"找到 {len(gz_files)} 个压缩日志文件")
        
        total_lines = 0
        for gz_file in sorted(gz_files):
            file_path = os.path.join(log_directory, gz_file)
            print(f"正在处理: {gz_file}")
            
            try:
                with gzip.open(file_path, 'rt', encoding='utf-8') as f:
                    file_lines = 0
                    for line in f:
                        line = line.strip()
                        if line:
                            parsed_log = self.parse_log_line(line)
                            if parsed_log:
                                self.logs_data.append(parsed_log)
                                file_lines += 1
                                total_lines += 1
                    print(f"  - 解析了 {file_lines} 行日志")
                    
            except Exception as e:
                print(f"处理文件 {gz_file} 时出错: {e}")
                
        print(f"总共解析了 {total_lines} 行日志")
        
    def parse_log_line(self, line):
        """解析单行日志"""
        try:
            # 使用空格分割，但需要处理User-Agent中可能包含空格的情况
            parts = line.split()
            
            # 如果字段数量不够，可能是因为某些字段为空或包含空格
            if len(parts) < 16:
                return None
                
            # 处理User-Agent字段可能包含空格的情况
            # User-Agent通常在引号中，需要重新组合
            if len(parts) > 22:
                # 找到User-Agent的开始和结束位置
                ua_start = -1
                ua_end = -1
                for i, part in enumerate(parts):
                    if part.startswith('"') and i > 10:
                        ua_start = i
                    if part.endswith('"') and ua_start != -1:
                        ua_end = i
                        break
                
                if ua_start != -1 and ua_end != -1:
                    # 重新组合User-Agent
                    ua_parts = parts[ua_start:ua_end+1]
                    user_agent = ' '.join(ua_parts)
                    # 重新构建parts数组
                    new_parts = parts[:ua_start] + [user_agent] + parts[ua_end+1:]
                    parts = new_parts
            
            # 确保至少有基本字段
            while len(parts) < 22:
                parts.append("-")
                
            log_entry = {}
            for i, field_name in self.field_mapping.items():
                if i < len(parts):
                    log_entry[field_name] = parts[i]
                else:
                    log_entry[field_name] = "-"
                    
            return log_entry
            
        except Exception as e:
            print(f"解析日志行时出错: {e}")
            print(f"问题行: {line}")
            return None
    
    def generate_statistics(self):
        """生成统计信息"""
        if not self.logs_data:
            print("没有日志数据可供分析")
            return
            
        print("\n=== 日志统计分析 ===")
        
        # 基本统计
        total_requests = len(self.logs_data)
        print(f"总请求数: {total_requests:,}")
        
        # HTTP状态码统计
        status_codes = Counter([log['HTTP状态码'] for log in self.logs_data])
        print(f"\nHTTP状态码分布:")
        for code, count in status_codes.most_common():
            percentage = (count / total_requests) * 100
            print(f"  {code}: {count:,} ({percentage:.2f}%)")
        
        # 缓存命中率统计
        cache_status = Counter([log['缓存HIT/MISS'] for log in self.logs_data])
        print(f"\n缓存命中情况:")
        for status, count in cache_status.most_common():
            percentage = (count / total_requests) * 100
            print(f"  {status}: {count:,} ({percentage:.2f}%)")
        
        # 流量统计
        total_bytes = sum([int(log['本次访问字节数大小']) for log in self.logs_data if log['本次访问字节数大小'].isdigit()])
        print(f"\n总流量: {self.format_bytes(total_bytes)}")
        
        # 热门URL统计
        urls = Counter([log['URL'] for log in self.logs_data])
        print(f"\n热门URL (Top 10):")
        for url, count in urls.most_common(10):
            percentage = (count / total_requests) * 100
            print(f"  {count:,} ({percentage:.2f}%) - {url[:80]}...")
        
        # 客户端IP统计
        client_ips = Counter([log['客户端IP'] for log in self.logs_data])
        print(f"\n热门客户端IP (Top 10):")
        for ip, count in client_ips.most_common(10):
            percentage = (count / total_requests) * 100
            print(f"  {ip}: {count:,} ({percentage:.2f}%)")
        
        # 省份统计
        provinces = Counter([log['省份'] for log in self.logs_data if log['省份'] != '-'])
        print(f"\n省份分布 (Top 10):")
        for province, count in provinces.most_common(10):
            percentage = (count / total_requests) * 100
            print(f"  {province}: {count:,} ({percentage:.2f}%)")
        
        # 响应时间统计
        response_times = [int(log['响应时间(毫秒)']) for log in self.logs_data if log['响应时间(毫秒)'].isdigit()]
        if response_times:
            avg_response_time = sum(response_times) / len(response_times)
            max_response_time = max(response_times)
            min_response_time = min(response_times)
            print(f"\n响应时间统计:")
            print(f"  平均响应时间: {avg_response_time:.2f} 毫秒")
            print(f"  最大响应时间: {max_response_time} 毫秒")
            print(f"  最小响应时间: {min_response_time} 毫秒")
    
    def format_bytes(self, bytes_num):
        """格式化字节数"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_num < 1024.0:
                return f"{bytes_num:.2f} {unit}"
            bytes_num /= 1024.0
        return f"{bytes_num:.2f} PB"
    
    def export_to_csv(self, filename="cdn_logs_analysis.csv"):
        """导出数据到CSV文件"""
        if not self.logs_data:
            print("没有数据可导出")
            return
            
        df = pd.DataFrame(self.logs_data)
        df.to_csv(filename, index=False, encoding='utf-8-sig')
        print(f"\n数据已导出到: {filename}")
        print(f"导出记录数: {len(df):,}")
    
    def export_statistics_to_json(self, filename="cdn_logs_statistics.json"):
        """导出统计信息到JSON文件"""
        if not self.logs_data:
            print("没有数据可导出")
            return
            
        stats = {
            "总请求数": len(self.logs_data),
            "HTTP状态码分布": dict(Counter([log['HTTP状态码'] for log in self.logs_data])),
            "缓存命中情况": dict(Counter([log['缓存HIT/MISS'] for log in self.logs_data])),
            "热门URL": dict(Counter([log['URL'] for log in self.logs_data]).most_common(20)),
            "客户端IP分布": dict(Counter([log['客户端IP'] for log in self.logs_data]).most_common(20)),
            "省份分布": dict(Counter([log['省份'] for log in self.logs_data if log['省份'] != '-']).most_common(20)),
            "生成时间": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(stats, f, ensure_ascii=False, indent=2)
        
        print(f"\n统计信息已导出到: {filename}")

def main():
    parser = argparse.ArgumentParser(description='CDN日志分析工具')
    parser.add_argument('--log-dir', default='log', help='日志文件目录 (默认: log)')
    parser.add_argument('--export-csv', action='store_true', help='导出CSV文件')
    parser.add_argument('--export-json', action='store_true', help='导出统计JSON文件')
    
    args = parser.parse_args()
    
    analyzer = CDNLogAnalyzer()
    
    # 提取和解析日志
    analyzer.extract_and_parse_logs(args.log_dir)
    
    # 生成统计信息
    analyzer.generate_statistics()
    
    # 导出文件
    if args.export_csv:
        analyzer.export_to_csv()
    
    if args.export_json:
        analyzer.export_statistics_to_json()

if __name__ == "__main__":
    main()