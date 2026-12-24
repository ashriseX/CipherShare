"""The Windows share window, opened with a file already attached."""
import ctypes
import time
import uuid


class _Guid(ctypes.Structure):
    _fields_ = [('data', ctypes.c_ubyte * 16)]

    @classmethod
    def of(cls, text):
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


class WindowsShareWindow:
    """The Windows share window for one top-level window.

    WhatsApp gives a desktop program no way to send a file from a personal
    account: its click-to-chat links cannot carry attachments, and the WhatsApp
    Business Cloud API sends from a registered business number, not from the
    user's own chats. Windows does offer its share window, where WhatsApp for
    Windows registers as a target for any file type. So the user picks
    WhatsApp, picks the chat and presses Send, with the file already attached.

    This is the documented WinRT share contract (DataTransferManager), called
    through ctypes so that no extra package is needed. The file is only
    OFFERED: the user still chooses the app and the chat, and nothing is sent
    automatically.

    Interfaces are called by their position in the COM method table; the
    positions come from the Windows SDK and are fixed for each interface.
    Every failure is raised as OSError so the caller can fall back.
    """
    IID_ASYNC_INFO = '{00000036-0000-0000-C000-000000000046}'
    IID_FOLDER_STATICS = '{08F327FF-85D5-48B9-AEE9-28511E339F9F}'      # IStorageFolderStatics
    IID_ITEM_ITERABLE = '{BB8B8418-65D1-544B-B083-6D172F568C73}'       # IIterable<IStorageItem>
    IID_MANAGER_INTEROP = '{3A3DCD6C-3EAB-43DC-BCDE-45671CE800C8}'     # IDataTransferManagerInterop
    IID_MANAGER = '{A5CAEE9B-8708-49D1-8D36-67D25A8DA00C}'             # IDataTransferManager
    HANDLER_IIDS = ('{00000000-0000-0000-C000-000000000046}',          # IUnknown
                    '{EC6F9CC8-46D0-5E0E-B4D2-7D7773AE37A0}',          # DataRequested handler
                    '{94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90}')          # IAgileObject
    E_NOINTERFACE, E_FAIL = -2147467262, -2147467259

    def __init__(self, hwnd):
        self.hwnd = hwnd
        self.items = None            # IIterable<IStorageItem> offered by the next share
        self.title = self.description = None
        self._combase = ctypes.WinDLL('combase')
        self._combase.WindowsCreateString.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32,
                                                      ctypes.POINTER(ctypes.c_void_p)]
        self._combase.WindowsCreateString.restype = ctypes.c_long
        self._combase.WindowsDeleteString.argtypes = [ctypes.c_void_p]
        self._combase.RoGetActivationFactory.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Guid),
                                                         ctypes.POINTER(ctypes.c_void_p)]
        self._combase.RoGetActivationFactory.restype = ctypes.c_long
        ctypes.WinDLL('ole32').CoInitializeEx(None, 2)   # harmless if Tk already did it
        self._interop = self._factory('Windows.ApplicationModel.DataTransfer.DataTransferManager',
                                      self.IID_MANAGER_INTEROP)
        manager = ctypes.c_void_p()
        self._check(self._call(self._interop, 3, ctypes.c_void_p, ctypes.POINTER(_Guid),
                               ctypes.POINTER(ctypes.c_void_p))(
            self._interop, hwnd, ctypes.byref(_Guid.of(self.IID_MANAGER)), ctypes.byref(manager)),
            'find the share manager for this window')
        self._manager = manager
        self._handler = self._make_handler()
        token = ctypes.c_int64()
        self._check(self._call(manager, 6, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int64))(
            manager, self._handler, ctypes.byref(token)), 'register the share handler')

    @staticmethod
    def _call(pointer, index, *argtypes, restype=ctypes.c_long):
        table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        return ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(table[index])

    @staticmethod
    def _check(result, action):
        if result < 0:
            raise OSError(f'Windows could not {action} (error 0x{result & 0xFFFFFFFF:08X}).')

    def _release(self, pointer):
        if pointer:
            self._call(pointer, 2, restype=ctypes.c_ulong)(pointer)

    def _query(self, pointer, iid, action):
        out = ctypes.c_void_p()
        self._check(self._call(pointer, 0, ctypes.POINTER(_Guid), ctypes.POINTER(ctypes.c_void_p))(
            pointer, ctypes.byref(_Guid.of(iid)), ctypes.byref(out)), action)
        return out

    def _string(self, text):
        handle = ctypes.c_void_p()
        self._check(self._combase.WindowsCreateString(text, len(text), ctypes.byref(handle)),
                    'prepare text for sharing')
        return handle

    def _factory(self, name, iid):
        out, handle = ctypes.c_void_p(), self._string(name)
        try:
            self._check(self._combase.RoGetActivationFactory(
                handle, ctypes.byref(_Guid.of(iid)), ctypes.byref(out)), 'start the Windows sharing service')
        finally:
            self._combase.WindowsDeleteString(handle)
        return out

    def _wait(self, operation, action, seconds=10):
        """Result of a WinRT async operation (IAsyncOperation: GetResults is method 8)."""
        info = self._query(operation, self.IID_ASYNC_INFO, action)
        status, deadline = ctypes.c_int(0), time.monotonic() + seconds
        try:
            while True:   # 0 started, 1 completed, 2 cancelled, 3 error
                self._check(self._call(info, 7, ctypes.POINTER(ctypes.c_int))(
                    info, ctypes.byref(status)), action)
                if status.value != 0 or time.monotonic() > deadline:
                    break
                time.sleep(0.01)
        finally:
            self._release(info)
        if status.value != 1:
            self._release(operation)
            raise OSError(f'Windows could not {action}.')
        result = ctypes.c_void_p()
        outcome = self._call(operation, 8, ctypes.POINTER(ctypes.c_void_p))(operation, ctypes.byref(result))
        self._release(operation)
        self._check(outcome, action)
        return result

    def _folder_items(self, folder_path):
        """Everything in a folder as IIterable<IStorageItem>. The share contract
        takes a collection, and a folder listing is the simplest way to get one,
        which is why each shared file sits alone in its own temporary folder."""
        statics = self._factory('Windows.Storage.StorageFolder', self.IID_FOLDER_STATICS)
        handle, operation = self._string(folder_path), ctypes.c_void_p()
        try:
            self._check(self._call(statics, 6, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(
                statics, handle, ctypes.byref(operation)), 'open the share folder')
        finally:
            self._combase.WindowsDeleteString(handle)
            self._release(statics)
        folder = self._wait(operation, 'open the share folder')
        operation = ctypes.c_void_p()
        try:   # IStorageFolder.GetItemsAsync() is method 15
            self._check(self._call(folder, 15, ctypes.POINTER(ctypes.c_void_p))(
                folder, ctypes.byref(operation)), 'read the share folder')
        finally:
            self._release(folder)
        view = self._wait(operation, 'read the share folder')
        try:
            return self._query(view, self.IID_ITEM_ITERABLE, 'prepare the file for sharing')
        finally:
            self._release(view)

    def _make_handler(self):
        """A minimal COM object: the DataRequested event handler. Windows calls
        Invoke when the share window opens and wants to know what is being shared."""
        accepted = [bytes(_Guid.of(iid)) for iid in self.HANDLER_IIDS]

        @ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(_Guid),
                            ctypes.POINTER(ctypes.c_void_p))
        def query_interface(this, iid, out):
            if bytes(iid.contents) in accepted:
                out[0] = this
                return 0
            out[0] = None
            return self.E_NOINTERFACE

        @ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)
        def add_ref(this):
            return 2   # lives as long as the application

        @ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)
        def release(this):
            return 1

        @ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
        def invoke(this, sender, arguments):
            try:
                self._supply(arguments)
                return 0
            except Exception:
                return self.E_FAIL

        table = (ctypes.c_void_p * 4)(*(ctypes.cast(function, ctypes.c_void_p)
                                        for function in (query_interface, add_ref, release, invoke)))
        self._keep = (table, query_interface, add_ref, release, invoke)   # never garbage-collect
        return ctypes.pointer(ctypes.cast(table, ctypes.c_void_p))

    def _supply(self, arguments):
        """Fill the share request: a title, a description and the file."""
        if not self.items:
            raise OSError('nothing to share')
        request, data, properties = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        try:
            self._check(self._call(arguments, 6, ctypes.POINTER(ctypes.c_void_p))(
                arguments, ctypes.byref(request)), 'read the share request')            # get_Request
            self._check(self._call(request, 6, ctypes.POINTER(ctypes.c_void_p))(
                request, ctypes.byref(data)), 'read the share request')                 # get_Data
            self._check(self._call(data, 7, ctypes.POINTER(ctypes.c_void_p))(
                data, ctypes.byref(properties)), 'read the share request')              # get_Properties
            self._check(self._call(properties, 7, ctypes.c_void_p)(properties, self.title),
                        'name the shared file')                                         # put_Title
            self._check(self._call(properties, 9, ctypes.c_void_p)(properties, self.description),
                        'describe the shared file')                                     # put_Description
            self._check(self._call(data, 22, ctypes.c_void_p)(data, self.items),
                        'attach the file')                                              # SetStorageItems
        finally:
            for pointer in (properties, data, request):
                self._release(pointer)

    def show(self, folder_path, title, description):
        """Open the share window offering every file in folder_path."""
        items = self._folder_items(folder_path)
        old = (self.items, self.title, self.description)
        self.items, self.title, self.description = items, self._string(title), self._string(description)
        self._release(old[0])
        for handle in old[1:]:
            if handle:
                self._combase.WindowsDeleteString(handle)
        self._check(self._call(self._interop, 4, ctypes.c_void_p)(self._interop, self.hwnd),
                    'open the share window')
