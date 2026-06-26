package config

import (
	"log"
	"strings"

	"github.com/spf13/viper"
)

type Config struct {
	Server   ServerConfig
	Database DatabaseConfig
	Redis    RedisConfig
	Security SecurityConfig
}

type ServerConfig struct {
	AdminPort string
	AdminPath string
}

type DatabaseConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	DBName   string
}

type RedisConfig struct {
	Host     string
	Port     string
	Password string
	DB       int
}

type SecurityConfig struct {
	JWTSecret     string
	AdminUsername string
	AdminPassword string

	// 可选：GeoIP 国家识别（MaxMind GeoLite2-Country.mmdb 路径）
	GeoIPDBPath string

	// 可选：ACME(Let's Encrypt) 自动签发证书的联系邮箱
	ACMEEmail string

	// ACME Directory URL（默认 Let's Encrypt 生产环境）
	ACMEDirectoryURL string

	// ZeroSSL（ACME）通常需要 External Account Binding (EAB)
	// 在此配置由 ZeroSSL 提供的 EAB KID 与 HMAC Key（推荐填 base64 编码后的 key）
	ZeroSSLEABKID     string
	ZeroSSLEABHMACKey string

	// 熔断：短时间多次高危/拦截后临时封禁IP
	CircuitBreakerEnabled       bool
	CircuitBreakerWindowSeconds int
	CircuitBreakerThreshold     int
	CircuitBreakerBlockSeconds  int
}

var AppConfig *Config

func LoadConfig() {
	viper.SetConfigName("config")
	viper.SetConfigType("yaml")
	viper.AddConfigPath("./config")
	viper.AddConfigPath(".")

	// 支持环境变量覆盖，如 SECURITY_JWTSECRET / DATABASE_HOST 等
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AutomaticEnv()

	// 绑定 Docker 环境变量（简化命名）
	_ = viper.BindEnv("database.host", "DB_HOST")
	_ = viper.BindEnv("database.port", "DB_PORT")
	_ = viper.BindEnv("database.user", "DB_USER")
	_ = viper.BindEnv("database.password", "DB_PASSWORD")
	_ = viper.BindEnv("database.dbname", "DB_NAME")
	_ = viper.BindEnv("redis.host", "REDIS_HOST")
	_ = viper.BindEnv("redis.port", "REDIS_PORT")
	_ = viper.BindEnv("redis.password", "REDIS_PASSWORD")
	_ = viper.BindEnv("redis.db", "REDIS_DB")
	_ = viper.BindEnv("server.adminPort", "ADMIN_PORT")
	_ = viper.BindEnv("server.adminPath", "ADMIN_PATH")
	_ = viper.BindEnv("security.jwtSecret", "JWT_SECRET")
	_ = viper.BindEnv("security.adminUsername", "ADMIN_USERNAME")
	_ = viper.BindEnv("security.adminPassword", "ADMIN_PASSWORD")

	// 设置默认值
	viper.SetDefault("server.adminPort", "9879")
	viper.SetDefault("server.adminPath", "/admin")
	viper.SetDefault("database.host", "localhost")
	viper.SetDefault("database.port", "3306")
	viper.SetDefault("database.user", "root")
	viper.SetDefault("database.password", "")
	viper.SetDefault("database.dbname", "aegiswaf")
	viper.SetDefault("redis.host", "localhost")
	viper.SetDefault("redis.port", "6379")
	viper.SetDefault("redis.password", "")
	viper.SetDefault("redis.db", 0)
	viper.SetDefault("security.jwtSecret", "your-secret-key-change-in-production")
	viper.SetDefault("security.adminUsername", "admin")
	viper.SetDefault("security.adminPassword", "change-me")
	viper.SetDefault("security.geoipDBPath", "")
	viper.SetDefault("security.acmeEmail", "")
	viper.SetDefault("security.acmeDirectoryURL", "https://acme-v02.api.letsencrypt.org/directory")
	viper.SetDefault("security.zeroSSLEABKID", "")
	viper.SetDefault("security.zeroSSLEABHMACKey", "")
	viper.SetDefault("security.circuitBreakerEnabled", true)
	viper.SetDefault("security.circuitBreakerWindowSeconds", 60)
	viper.SetDefault("security.circuitBreakerThreshold", 20)
	viper.SetDefault("security.circuitBreakerBlockSeconds", 600)

	if err := viper.ReadInConfig(); err != nil {
		log.Println("配置文件不存在，使用默认配置")
	}

	AppConfig = &Config{
		Server: ServerConfig{
			AdminPort: viper.GetString("server.adminPort"),
			AdminPath: viper.GetString("server.adminPath"),
		},
		Database: DatabaseConfig{
			Host:     viper.GetString("database.host"),
			Port:     viper.GetString("database.port"),
			User:     viper.GetString("database.user"),
			Password: viper.GetString("database.password"),
			DBName:   viper.GetString("database.dbname"),
		},
		Redis: RedisConfig{
			Host:     viper.GetString("redis.host"),
			Port:     viper.GetString("redis.port"),
			Password: viper.GetString("redis.password"),
			DB:       viper.GetInt("redis.db"),
		},
		Security: SecurityConfig{
			JWTSecret:         viper.GetString("security.jwtSecret"),
			AdminUsername:     viper.GetString("security.adminUsername"),
			AdminPassword:     viper.GetString("security.adminPassword"),
			GeoIPDBPath:       viper.GetString("security.geoipDBPath"),
			ACMEEmail:         viper.GetString("security.acmeEmail"),
			ACMEDirectoryURL:  viper.GetString("security.acmeDirectoryURL"),
			ZeroSSLEABKID:     viper.GetString("security.zeroSSLEABKID"),
			ZeroSSLEABHMACKey: viper.GetString("security.zeroSSLEABHMACKey"),

			CircuitBreakerEnabled:       viper.GetBool("security.circuitBreakerEnabled"),
			CircuitBreakerWindowSeconds: viper.GetInt("security.circuitBreakerWindowSeconds"),
			CircuitBreakerThreshold:     viper.GetInt("security.circuitBreakerThreshold"),
			CircuitBreakerBlockSeconds:  viper.GetInt("security.circuitBreakerBlockSeconds"),
		},
	}

	log.Println("配置加载完成")
}
