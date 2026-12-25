variable "bits" {
  type    = number
  default = 3072
}
variable "spec" {
  type = string
}
locals {
  algorithm = "RSA"
}
resource "tls_private_key" "v" {
  algorithm = local.algorithm # expect: RSA-3072
  rsa_bits  = var.bits
}
resource "aws_kms_key" "w" {
  customer_master_key_spec = var.spec
}
