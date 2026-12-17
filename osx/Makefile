HOMEBREW_PREFIX:=/usr/local
HOMEBREW_BIN:=$(HOMEBREW_PREFIX)/bin/brew

all: $(HOMEBREW_BIN) brew-bundle

$(HOMEBREW_BIN):
	curl -fsSL https://raw.githubusercontent.com/Homebrew/install/master/install > /tmp/homebrew-install.rb
	/usr/bin/ruby /tmp/homebrew-install.rb

brew-bundle: $(HOMEBREW_BIN)
	brew bundle check || brew bundle

profile-bash:
	__bashrc_bench=1 . ~/.bashrc

# Enable Touch ID for sudo via /etc/pam.d/sudo_local (macOS Sonoma 14+).
# Unlike /etc/pam.d/sudo, sudo_local survives reboots and macOS updates.
.PHONY: touch-id-sudo
touch-id-sudo:
	test -r /etc/pam.d/sudo_local.template
	grep -q '^auth.*pam_tid\.so' /etc/pam.d/sudo_local 2>/dev/null || \
	  sed 's/^#auth/auth/' /etc/pam.d/sudo_local.template | sudo tee /etc/pam.d/sudo_local >/dev/null
