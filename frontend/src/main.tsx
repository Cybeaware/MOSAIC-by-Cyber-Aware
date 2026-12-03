import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import PostgresApp from './PostgresApp'
import './style.css'

const usePostgreSqlApi = import.meta.env.VITE_MOSAIC_API_MODE === 'postgresql'
const RootApp = usePostgreSqlApi ? PostgresApp : App

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <RootApp />
  </React.StrictMode>
)
