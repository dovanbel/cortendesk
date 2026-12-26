<div class="row">
    <div class="col-lg-8">
        <div class="card">
            <div class="card-header d-flex justify-content-between align-items-center">
                <h5 class="card-title mb-0">{{ __('directory.active_directory') }}</h5>
                @if ($active)
                    <span class="badge bg-success-subtle text-success">{{ __('common.enabled') }}</span>
                @else
                    <span class="badge bg-secondary-subtle text-secondary">{{ __('common.disabled') }}</span>
                @endif
            </div>
            <div class="card-body">
                <p class="text-muted fs-13">{{ __('directory.intro') }}</p>

                @if ($saved)
                    <div class="alert alert-success py-2"><i class="ri-check-line me-1"></i>{{ __('settings.settings_saved') }}</div>
                @endif

                <form wire:submit="save">
                    <div class="form-check form-switch mb-3">
                        <input class="form-check-input" type="checkbox" role="switch" id="directoryEnabled" wire:model="enabled">
                        <label class="form-check-label" for="directoryEnabled">{{ __('directory.enable') }}</label>
                    </div>
                    <div class="mb-3">
                        <label class="form-label" for="directoryServers">{{ __('directory.servers') }}</label>
                        <input type="text" id="directoryServers" class="form-control @error('servers') is-invalid @enderror"
                               wire:model="servers" placeholder="ldaps://dc1.ad.example.com ldaps://dc2.ad.example.com">
                        @error('servers') <div class="invalid-feedback">{{ $message }}</div> @enderror
                    </div>
                    <div class="mb-3">
                        <label class="form-label" for="directoryCa">{{ __('directory.ca') }}</label>
                        <textarea id="directoryCa" rows="3" class="form-control font-monospace fs-12 @error('caCertificate') is-invalid @enderror"
                                  wire:model="caCertificate" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
                        @error('caCertificate') <div class="invalid-feedback">{{ $message }}</div> @enderror
                        <div class="form-text">{{ __('directory.ca_help') }}</div>
                    </div>
                    <div class="mb-3">
                        <label class="form-label" for="directoryBase">{{ __('directory.base_dn') }}</label>
                        <input type="text" id="directoryBase" class="form-control @error('baseDn') is-invalid @enderror"
                               wire:model="baseDn" placeholder="DC=ad,DC=example,DC=com">
                        @error('baseDn') <div class="invalid-feedback">{{ $message }}</div> @enderror
                    </div>
                    <div class="row">
                        <div class="col-md-6 mb-3">
                            <label class="form-label" for="directoryBindUser">{{ __('directory.bind_user') }}</label>
                            <input type="text" id="directoryBindUser" class="form-control @error('bindUser') is-invalid @enderror"
                                   wire:model="bindUser" autocomplete="off" placeholder="svc-cortendesk@ad.example.com">
                            @error('bindUser') <div class="invalid-feedback">{{ $message }}</div> @enderror
                        </div>
                        <div class="col-md-6 mb-3">
                            <label class="form-label" for="directoryBindPassword">{{ __('directory.bind_password') }}</label>
                            <input type="password" id="directoryBindPassword" class="form-control @error('bindPassword') is-invalid @enderror"
                                   wire:model="bindPassword" autocomplete="new-password"
                                   placeholder="{{ $bindPasswordSet ? __('settings.stored_leave_blank_to_keep') : '' }}">
                            @error('bindPassword') <div class="invalid-feedback">{{ $message }}</div> @enderror
                        </div>
                    </div>
                    <div class="mb-3">
                        <label class="form-label" for="directoryGroups">{{ __('directory.groups') }}</label>
                        <textarea id="directoryGroups" rows="3" class="form-control @error('groups') is-invalid @enderror" wire:model="groups"></textarea>
                        @error('groups') <div class="invalid-feedback">{{ $message }}</div> @enderror
                        <div class="form-text">{{ __('directory.groups_help') }}</div>
                    </div>
                    <div class="row">
                        <div class="col-md-4 mb-2">
                            <label class="form-label" for="directoryMaxFailures">{{ __('directory.max_failures') }}</label>
                            <input type="number" min="1" id="directoryMaxFailures" class="form-control @error('maxFailures') is-invalid @enderror" wire:model="maxFailures">
                            @error('maxFailures') <div class="invalid-feedback">{{ $message }}</div> @enderror
                        </div>
                        <div class="col-md-4 mb-2">
                            <label class="form-label" for="directoryFailureMinutes">{{ __('directory.failure_minutes') }}</label>
                            <input type="number" min="1" id="directoryFailureMinutes" class="form-control @error('failureMinutes') is-invalid @enderror" wire:model="failureMinutes">
                            @error('failureMinutes') <div class="invalid-feedback">{{ $message }}</div> @enderror
                        </div>
                        <div class="col-md-4 mb-2">
                            <label class="form-label" for="directoryMaxDisable">{{ __('directory.max_disable') }}</label>
                            <input type="number" min="1" id="directoryMaxDisable" class="form-control @error('maxDisable') is-invalid @enderror" wire:model="maxDisable">
                            @error('maxDisable') <div class="invalid-feedback">{{ $message }}</div> @enderror
                        </div>
                    </div>
                    <div class="form-text mb-3">{{ __('directory.limits_help') }}</div>

                    <button type="submit" class="btn btn-primary"><i class="ri-save-line me-1"></i>{{ __('settings.save_settings') }}</button>
                    <button type="button" class="btn btn-light" wire:click="test" wire:loading.attr="disabled" @disabled(! $bindPasswordSet)>
                        <i class="ri-plug-line me-1"></i>{{ __('directory.test') }}
                    </button>
                </form>

                @foreach ($testResult as $line)
                    <div class="mt-2 alert {{ $line['ok'] ? 'alert-success' : 'alert-danger' }} py-2 mb-0 fs-13">{{ $line['text'] }}</div>
                @endforeach

                @if ($active)
                    <hr>
                    <p class="text-muted fs-13 mb-2">{{ __('directory.import_help') }}</p>
                    <button type="button" class="btn btn-light" wire:click="importPeople" wire:loading.attr="disabled" wire:target="importPeople"
                            wire:confirm="{{ __('directory.import_confirm') }}">
                        <i class="ri-user-add-line me-1"></i>{{ __('directory.import') }}
                    </button>
                    @foreach ($importResult as $line)
                        <div class="mt-2 alert {{ $line['ok'] ? 'alert-success' : 'alert-warning' }} py-2 mb-0 fs-13">{{ $line['text'] }}</div>
                    @endforeach
                @endif

                @if ($active)
                    <div class="form-text mt-3 {{ $sync === null ? '' : ($sync['ok'] ? 'text-success' : 'text-danger') }}">
                        @if ($sync === null)
                            {{ __('directory.sync_never') }}
                        @elseif ($sync['ok'])
                            {{ __('directory.sync_ok', ['when' => \Illuminate\Support\Carbon::parse($sync['at'])->diffForHumans()]) }}
                        @else
                            {{ __('directory.sync_failed', ['when' => \Illuminate\Support\Carbon::parse($sync['at'])->diffForHumans(), 'error' => $sync['message']]) }}
                        @endif
                    </div>
                @endif
            </div>
        </div>
    </div>
</div>
