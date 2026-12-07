require "digest/md5"
require "digest/sha1"
require "digest/sha2"

module Legacy
  def self.checksum(data)
    Digest::MD5.hexdigest(data)
  end

  def self.old_tag(data)
    Digest::SHA1.hexdigest(data)
  end

  def self.base64_checksum(data)
    Digest::MD5.base64digest(data)
  end

  def self.strong_checksum(data)
    Digest::SHA256.hexdigest(data)
  end
end
