import { releaseFileReferences } from '../security/guards.js';

/**
 * Ephemeral in-memory workspace state.
 * Never persists passwords, encryption keys, or file contents.
 */
export function createWorkspaceState() {
  const state = {
    category: 'All',
    searchQuery: '',
    activeTool: null,
    selectedFiles: [],
    validationErrors: [],
  };

  return {
    getState() {
      return {
        category: state.category,
        searchQuery: state.searchQuery,
        activeTool: state.activeTool,
        selectedFiles: [...state.selectedFiles],
        validationErrors: [...state.validationErrors],
      };
    },

    setCategory(category) {
      state.category = category;
    },

    setSearchQuery(query) {
      state.searchQuery = String(query ?? '');
    },

    setActiveTool(tool) {
      if (state.activeTool?.id !== tool?.id) {
        releaseFileReferences(state.selectedFiles);
        state.selectedFiles = [];
        state.validationErrors = [];
      }
      state.activeTool = tool ?? null;
    },

    setFiles(files, errors = []) {
      releaseFileReferences(state.selectedFiles);
      state.selectedFiles = Array.isArray(files) ? [...files] : [];
      state.validationErrors = Array.isArray(errors) ? [...errors] : [];
    },

    resetWorkspace() {
      releaseFileReferences(state.selectedFiles);
      state.selectedFiles = [];
      state.validationErrors = [];
    },
  };
}
