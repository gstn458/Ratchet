# algorithm = "RSA" in a comment
resource "tls_private_key" "a" {
  algorithm = "RSA" # expect: RSA-4096
  rsa_bits  = 4096
}
resource "tls_private_key" "b" {
  algorithm   = "ECDSA" # expect: ECDSA-P-384
  ecdsa_curve = "P384"
}
resource "aws_kms_key" "c" {
  customer_master_key_spec = "RSA_2048" # expect: RSA-2048
}
resource "aws_kms_key" "d" {
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}
resource "aws_kms_key" "e" {
  customer_master_key_spec = "ML_DSA_65" # expect: ML-DSA-65
}
resource "azurerm_key_vault_key" "f" {
  key_type = "RSA" # expect: RSA-3072
  key_size = 3072
}
resource "google_kms_crypto_key" "g" {
  version_template {
    algorithm = "EC_SIGN_P256_SHA256" # expect: ECDSA-P-256
  }
}
resource "aws_lb_listener" "h" {
  ssl_policy = "ELBSecurityPolicy-2016-08" # expect: TLSv1.0, TLSv1.1
}
resource "aws_cloudfront_distribution" "i" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
resource "azurerm_storage_account" "j" {
  min_tls_version = "TLS1_0" # expect: TLSv1.0
}
resource "random_shuffle" "k" {
  algorithm = "RSA"
}
