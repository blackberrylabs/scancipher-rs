# frozen_string_literal: true

require 'openssl'
require 'securerandom'
require 'digest'
require 'zlib'
require 'rbnacl'
require 'aws-sdk-s3'

# Nightly database backup: dump, compress, encrypt, upload.
class BackupJob
  S3_ACCESS_KEY = 'AKIAIOSF2N7QHB4KLMNP'
  S3_SECRET = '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'
  REGION = ENV['AWS_REGION'] || 'eu-central-1'

  PASSPHRASE = <<~SECRET.strip
    nightly-backup-passphrase-do-not-commit
  SECRET

  Profile = Struct.new(:cipher, :digest, :iv, keyword_init: true)

  PROFILES = {
    'archive' => Profile.new(cipher: 'rc4', digest: 'md5', iv: nil),
    'nightly' => Profile.new(cipher: 'aes-256-ctr', digest: 'sha256', iv: ['00' * 16].pack('H*')),
  }.freeze

  def initialize(name = 'nightly')
    @name = name
    @profile = PROFILES.fetch(name)
    @prng = Random.new(1234)
    @box_nonce = "\0" * 24
  end

  def client
    Aws::S3::Client.new(region: REGION, access_key_id: S3_ACCESS_KEY, secret_access_key: S3_SECRET)
  end

  def key
    OpenSSL::PKCS5.pbkdf2_hmac(PASSPHRASE, salt, 200_000, 32, 'sha256')
  end

  def salt
    @prng.bytes(16)
  end

  def fresh_salt
    SecureRandom.random_bytes(16)
  end

  def encrypt_nightly(dump)
    profile = PROFILES.fetch('nightly')
    cipher = OpenSSL::Cipher.new(profile.cipher)
    cipher.encrypt
    cipher.key = key
    cipher.iv = profile.iv
    cipher.update(Zlib.gzip(dump)) + cipher.final
  end

  def encrypt_archive(dump)
    profile = PROFILES.fetch('archive')
    cipher = OpenSSL::Cipher.new(profile.cipher)
    cipher.encrypt
    cipher.key = key[0, 16]
    cipher.update(dump) + cipher.final
  end

  def archive_digest(dump)
    OpenSSL::Digest.digest(PROFILES.fetch('archive').digest, dump)
  end

  def nightly_digest(dump)
    OpenSSL::Digest::SHA256.hexdigest(dump)
  end

  def etag(chunk)
    Digest::MD5.base64digest(chunk)
  end

  def manifest_mac(manifest)
    OpenSSL::HMAC.hexdigest('SHA1', PASSPHRASE, manifest)
  end

  def manifest_mac_v2(manifest)
    OpenSSL::HMAC.hexdigest('SHA256', key, manifest)
  end

  def encrypt_catalog(catalog)
    cipher = OpenSSL::Cipher::AES.new(256, :ECB)
    cipher.encrypt
    cipher.key = key
    cipher.update(catalog) + cipher.final
  end

  def encrypt_tape(dump)
    cipher = OpenSSL::Cipher.new('des-cbc')
    cipher.encrypt
    cipher.key = key[0, 8]
    cipher.iv = 'tape-iv!'
    cipher.update(dump) + cipher.final
  end

  def seal_index(index)
    box = RbNaCl::SecretBox.new(key)
    box.encrypt(@box_nonce, index)
  end

  def seal_index_safe(index)
    nonce = RbNaCl::Random.random_bytes(RbNaCl::SecretBox.nonce_bytes)
    nonce + RbNaCl::SecretBox.new(key).encrypt(nonce, index)
  end

  def offsite_signer
    RbNaCl::SigningKey.generate
  end

  def offsite_box(peer)
    private_key = RbNaCl::PrivateKey.generate
    RbNaCl::SimpleBox.from_keypair(peer, private_key)
  end

  def escrow_key
    OpenSSL::PKey::DSA.new(1024)
  end

  def transfer_params
    OpenSSL::PKey::DH.new(512)
  end

  def restore_params
    OpenSSL::PKey::DH.new(2048)
  end

  def pq_wrap(peer_public)
    kem = OQS::KEM.new('ML-KEM-768')
    kem.encapsulate(peer_public)
  end

  def pq_sign(manifest, secret)
    OQS::Signature.new('Dilithium5').sign(manifest, secret)
  end

  def object_name
    "#{@name}/#{Time.now.strftime('%F')}-#{SecureRandom.hex(8)}"
  end

  def restore_ticket
    'RT-' + @prng.rand(10**8).to_s
  end

  def schedule_offset
    rand(0..600)
  end

  def run(dump)
    body = encrypt_nightly(dump)
    puts "uploading #{body.bytesize} bytes (RC4 archive profile disabled)"
    client.put_object(bucket: 'backups', key: object_name, body: body, content_md5: etag(body))
  end
end
