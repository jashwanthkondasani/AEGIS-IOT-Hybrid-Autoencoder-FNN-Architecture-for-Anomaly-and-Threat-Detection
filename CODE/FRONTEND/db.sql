-- AEGIS-IoT MySQL Database Schema
-- Compatible with MySQL 8.x / 9.x and MySQL Workbench

CREATE DATABASE IF NOT EXISTS Satlite;
USE Satlite;

CREATE TABLE IF NOT EXISTS users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(120) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(40) NOT NULL DEFAULT 'Analyst',
    email_verified TINYINT(1) NOT NULL DEFAULT 1,
    email_validation_status VARCHAR(64) NOT NULL DEFAULT 'email_otp_verified',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_otps (
    id INT PRIMARY KEY AUTO_INCREMENT,
    session_token VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(120) NOT NULL UNIQUE,
    otp_hash VARCHAR(128) NOT NULL,
    otp_expires_at DATETIME NOT NULL,
    failed_attempts INT NOT NULL DEFAULT 0,
    last_sent_at DATETIME NOT NULL,
    is_verified TINYINT(1) NOT NULL DEFAULT 0,
    verified_at DATETIME DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_email_otps_token (session_token),
    INDEX idx_email_otps_email (email)
);

CREATE TABLE IF NOT EXISTS prediction_logs (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_email VARCHAR(120) NOT NULL DEFAULT 'GUEST',
    predicted_class VARCHAR(64) NOT NULL,
    is_threat TINYINT(1) NOT NULL DEFAULT 0,
    severity VARCHAR(32) NOT NULL DEFAULT 'Safe',
    category VARCHAR(80) NOT NULL DEFAULT 'Normal IoT Telemetry',
    model_used VARCHAR(120) NOT NULL,
    control_status VARCHAR(32) NOT NULL DEFAULT 'Safe',
    recommended_action VARCHAR(160) DEFAULT NULL,
    flow_duration DOUBLE DEFAULT NULL,
    header_length DOUBLE DEFAULT NULL,
    protocol_type DOUBLE DEFAULT NULL,
    rst_count DOUBLE DEFAULT NULL,
    tot_sum DOUBLE DEFAULT NULL,
    min_val DOUBLE DEFAULT NULL,
    max_val DOUBLE DEFAULT NULL,
    avg_val DOUBLE DEFAULT NULL,
    tot_size DOUBLE DEFAULT NULL,
    iat DOUBLE DEFAULT NULL,
    magnitude DOUBLE DEFAULT NULL,
    variance DOUBLE DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS dataset_uploads (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_email VARCHAR(120) NOT NULL DEFAULT 'GUEST',
    filename VARCHAR(180) NOT NULL,
    row_count INT NOT NULL DEFAULT 0,
    source_type VARCHAR(40) NOT NULL DEFAULT 'upload',
    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
